package driver

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/gatework/snmp/internal/inventory"
	"github.com/gatework/snmp/internal/mib"
	"github.com/gatework/snmp/internal/model"
	"github.com/gatework/snmp/internal/query"
	"github.com/gatework/snmp/internal/schema"
)

// PowerSupply preserves vendor-specific type and status descriptions.
type PowerSupply = inventory.PowerSupply

// EnvironmentReading identifies one physical source. Index is empty for scalars.
type EnvironmentReading = inventory.EnvironmentReading

// Environment summarizes the fan bank and first two supplies. Readings retain
// the original typed values, including observations outside those two slots.
type Environment = inventory.Environment

type environmentMetric uint8

const (
	fanSummary environmentMetric = iota
	firstSupplyState
	secondSupplyState
	firstSupplyType
	secondSupplyType
)

// Environment reads only the tables selected for the active driver. All
// metrics share a per-operation snapshot. Partial walks remain visible.
func (c *Client) Environment(ctx context.Context) (Sample[Environment], error) {
	ctx = c.Observation(ctx)
	if c.Provider(ctx, "chassis") == maipuClass {
		return c.maipuEnvironment(ctx)
	}
	q := newEnvironment(c, c.Provider(ctx, "chassis"))
	out := Sample[Environment]{ObservedAt: c.ObservationTime(ctx)}
	out.Data.Fan = q.metric(ctx, fanSummary)
	out.Data.PowerSupplies = q.powerSupplies(ctx)
	out.Data.Readings = q.readings
	var err error
	out.Completion, err = q.result()
	return out, err
}

type environmentSource struct {
	symbol Symbol
	index  Index
}

type envValues map[Index]string

// Keep the coverage beside the cells. An absent slot is a conclusion
// about this source alone, including on the second access to a cached walk.
type envObservation struct {
	cells      map[Index]Field[string]
	labels     envValues
	completion Completion
	invalid    bool
}

func (o envObservation) cell(k Index) Field[string] {
	if f, ok := o.cells[k]; ok {
		return f
	}
	if o.completion == Complete {
		return Field[string]{State: Absent}
	}
	return Field[string]{}
}

func (o envObservation) empty() bool {
	return len(o.cells) == 0 && (o.completion == Complete || o.completion == Unsupported)
}

type environmentQuery struct {
	client *Client
	id     string

	cache     map[environmentSource]envObservation
	readings  []EnvironmentReading
	available bool
	issues    []error
	gap       State // evidence for an unreported summary value, reset per metric
}

func newEnvironment(c *Client, id string) *environmentQuery {
	return &environmentQuery{client: c, id: id, cache: make(map[environmentSource]envObservation)}
}

func (q *environmentQuery) result() (Completion, error) {
	if len(q.issues) > 0 {
		return Partial, errors.Join(ErrIncomplete, errors.Join(q.issues...))
	}
	if !q.available {
		return Unsupported, ErrUnsupported
	}
	return Complete, nil
}

func (q *environmentQuery) table(ctx context.Context, sym Symbol) envValues {
	o := q.load(ctx, environmentSource{symbol: sym})
	if o.invalid {
		q.gap = Invalid
	} else if o.completion != Complete && q.gap != Invalid {
		q.gap = Unknown
	}
	return o.labels
}

func (q *environmentQuery) scalar(ctx context.Context, sym Symbol) string {
	return q.instance(ctx, sym, "")
}

func (q *environmentQuery) instance(ctx context.Context, sym Symbol, k Index) string {
	f := q.load(ctx, environmentSource{symbol: sym, index: k}).cell(k)
	if f.State == Invalid || f.State == Unknown && q.gap != Invalid {
		q.gap = f.State
	}
	return f.Value
}

func (q *environmentQuery) load(ctx context.Context, src environmentSource) envObservation {
	if cached, ok := q.cache[src]; ok {
		return cached
	}
	o := q.observe(ctx, src)
	q.cache[src] = o
	return o
}

func (q *environmentQuery) observe(ctx context.Context, src environmentSource) envObservation {
	dir := q.client.Directory
	obj, ok := dir.Lookup(src.symbol)
	if !ok || !schema.Readable(obj) {
		q.issues = append(q.issues, fmt.Errorf("%s: %w", src.symbol, ErrUnsupported))
		return envObservation{}
	}
	col, err := query.ReadLeaf(ctx, q.client.reader, dir, src.symbol, query.Selection{Exact: src.index})
	out := envObservation{completion: col.Completion}
	if col.Completion == Unsupported && model.Only(err, ErrUnsupported) {
		return out
	}
	if err != nil {
		q.issues = append(q.issues, fmt.Errorf("%s: %w", src.symbol, err))
	} else {
		q.available = true
	}
	out.cells = make(map[Index]Field[string], len(col.Data))
	out.labels = make(envValues, len(col.Data))
	for _, k := range SortedIndices(col.Data) {
		raw := col.Data[k]
		f := Field[string]{State: raw.State}
		if raw.State == Present {
			label, e := environmentLabel(obj, raw.Value)
			if e != nil {
				q.issues = append(q.issues, fmt.Errorf("%s.%s: %w", src.symbol, k, e))
				f.State, out.completion = Invalid, Partial
			} else {
				f.Value = label
				out.labels[k] = label
				q.readings = append(q.readings, EnvironmentReading{Source: src.symbol, Index: k, Value: raw.Value.Clone()})
			}
		}
		out.cells[k] = f
		out.invalid = out.invalid || f.State == Invalid
	}
	return out
}

func environmentLabel(o mib.Object, v Value) (string, error) {
	switch o.Type {
	case "OCTETSTR":
		return Text(v)
	case "OBJECTID":
		if v.Kind != ObjectID {
			return "", ErrMalformed
		}
		if name, ok := mib.Product(string(v.OID)); ok {
			return name, nil
		}
		return string(v.OID), nil
	case "UNSIGNED32", "GAUGE":
		n, err := unsigned32(v)
		if err != nil {
			return "", err
		}
		return strconv.FormatUint(uint64(n), 10), nil
	case "INTEGER", "INTEGER32":
		code, err := capInt32(v)
		if err != nil {
			return "", err
		}
		var label string
		for name, n := range o.Enums {
			if n == int64(code) && (label == "" || name < label) {
				label = name
			}
		}
		if label != "" {
			return label, nil
		}
		return strconv.FormatInt(int64(code), 10), nil
	default:
		return "", ErrUnsupported
	}
}

func (q *environmentQuery) metric(ctx context.Context, m environmentMetric) Field[string] {
	q.gap = Absent
	var s string
	var supported bool
	if m == fanSummary {
		s, supported = q.fans(ctx)
	} else {
		s, supported = q.supply(ctx, 1+int(m-firstSupplyState)%2, m >= firstSupplyType)
	}
	if !supported {
		return Field[string]{}
	}
	if s == "" {
		return Field[string]{State: q.gap}
	}
	return Field[string]{State: Present, Value: s}
}

func (q *environmentQuery) uncertain(reason string) string {
	q.gap = Invalid
	q.issues = append(q.issues, fmt.Errorf("%s: %w", reason, ErrUnsupported))
	return ""
}

func envTruthy(s string) bool { return s != "" && s != "0" }

func timetraState(s string) string {
	return strings.Replace(strings.Replace(s, "deviceState", "", 1), "device", "", 1)
}
