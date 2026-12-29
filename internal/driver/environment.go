package driver

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/gatework/snmp/internal/inventory"
	"github.com/gatework/snmp/internal/mib"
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
	ctx = c.operation(ctx)
	if c.Provider(ctx, "chassis") == maipuClass {
		return c.maipuEnvironment(ctx)
	}
	q := newEnvironment(c, c.Provider(ctx, "chassis"))
	out := Sample[Environment]{ObservedAt: c.session.SnapshotTime()}
	out.Data.Fan = q.metric(ctx, fanSummary)
	for i := range out.Data.PowerSupplies {
		ps := &out.Data.PowerSupplies[i]
		ps.Status = q.metric(ctx, firstSupplyState+environmentMetric(i))
		ps.Type = q.metric(ctx, firstSupplyType+environmentMetric(i))
	}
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

type environmentQuery struct {
	client *Client
	id     string

	cache     map[environmentSource]envValues
	readings  []EnvironmentReading
	available bool
	issues    []error
}

func newEnvironment(c *Client, id string) *environmentQuery {
	return &environmentQuery{client: c, id: id, cache: make(map[environmentSource]envValues)}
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
	return q.load(ctx, environmentSource{symbol: sym})
}

func (q *environmentQuery) scalar(ctx context.Context, sym Symbol) string {
	return q.table(ctx, sym)[""]
}

func (q *environmentQuery) instance(ctx context.Context, sym Symbol, k Index) string {
	return q.load(ctx, environmentSource{symbol: sym, index: k})[k]
}

func (q *environmentQuery) load(ctx context.Context, src environmentSource) envValues {
	if cached, ok := q.cache[src]; ok {
		return cached
	}
	dir := q.client.Directory
	obj, ok := dir.Lookup(src.symbol)
	if !ok || !schema.Readable(obj) {
		q.issues = append(q.issues, fmt.Errorf("%s: %w", src.symbol, ErrUnsupported))
		return nil
	}
	var cells map[Index]Field[Value]
	var err error
	if obj.Column && src.index == "" {
		col, e := q.client.strategyColumn(ctx, src.symbol)
		cells, err = col.Data, e
	} else {
		cells, err = q.get(ctx, dir, src)
	}
	if errors.Is(err, ErrUnsupported) && !errors.Is(err, ErrIncomplete) {
		q.cache[src] = nil
		return nil
	}
	if err != nil {
		q.issues = append(q.issues, fmt.Errorf("%s: %w", src.symbol, err))
	} else {
		q.available = true
	}
	out := make(envValues)
	for _, k := range SortedIndices(cells) {
		f := cells[k]
		if f.State != Present {
			continue
		}
		label, err := environmentLabel(obj, f.Value)
		if err != nil {
			q.issues = append(q.issues, fmt.Errorf("%s.%s: %w", src.symbol, k, err))
			continue
		}
		out[k] = label
		q.readings = append(q.readings, EnvironmentReading{Source: src.symbol, Index: k, Value: f.Value.Clone()})
	}
	q.cache[src] = out
	return out
}

func (q *environmentQuery) get(ctx context.Context, dir schema.Catalog, src environmentSource) (map[Index]Field[Value], error) {
	oid, err := dir.Resolve(src.symbol)
	if err != nil {
		return nil, err
	}
	if src.index != "" {
		if _, err = dir.DecodeIndex(src.symbol, src.index); err != nil {
			return nil, err
		}
		oid += "." + OID(src.index)
	}
	v, err := q.client.reader.Read(ctx, oid)
	if onlyMissing(err) || err == nil && v.Kind == Missing {
		return map[Index]Field[Value]{}, nil
	}
	if err != nil {
		return nil, err
	}
	return map[Index]Field[Value]{src.index: {State: Present, Value: v}}, nil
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
		if v.Kind != Integer || v.Int < -2147483648 || v.Int > 2147483647 {
			return "", ErrMalformed
		}
		var label string
		for name, n := range o.Enums {
			if n == v.Int && (label == "" || name < label) {
				label = name
			}
		}
		if label != "" {
			return label, nil
		}
		return strconv.FormatInt(v.Int, 10), nil
	default:
		return "", ErrUnsupported
	}
}

func (q *environmentQuery) metric(ctx context.Context, m environmentMetric) Field[string] {
	before := len(q.issues)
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
	if len(q.issues) > before && s == "" {
		return Field[string]{State: Invalid}
	}
	if s == "" {
		return Field[string]{State: Absent}
	}
	return Field[string]{State: Present, Value: s}
}

func (q *environmentQuery) uncertain(reason string) string {
	q.issues = append(q.issues, fmt.Errorf("%s: %w", reason, ErrUnsupported))
	return ""
}

func envTruthy(s string) bool { return s != "" && s != "0" }

func timetraState(s string) string {
	return strings.Replace(strings.Replace(s, "deviceState", "", 1), "device", "", 1)
}
