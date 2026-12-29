package change

import (
	"context"
	"maps"
	"math"
	"slices"
	"strings"

	"github.com/gatework/snmp/internal/model"
)

const bridgeBranch = "qbridge"

// Resolution binds a selected branch to the mapping entries and scalar
// prerequisites used by its planner. Bit is a zero-based bitmap offset.
// Written fields already carry their original observations in the steps.
type Resolution struct {
	Resolver string    `json:"resolver"`
	Branch   string    `json:"branch"`
	Bit      *uint32   `json:"bit,omitempty"`
	Tables   []Mapping `json:"tables,omitempty"`
	Fields   []Input   `json:"fields,omitempty"`
}

// Mapping retains the numeric rows relevant to the chosen resolver.
// An empty projection is significant, especially for an optional table.
type Mapping struct {
	Key  string           `json:"key"`
	Rows map[string]int64 `json:"rows"`
}

// Input records an observed prerequisite which has no explicit SET.
type Input struct {
	Key   string      `json:"key"`
	Index string      `json:"index"`
	Value model.Value `json:"value"`
}

// Resolution returns a detached copy. Direct batches have no dynamic mapping.
func (p Plan) Resolution() (Resolution, bool) {
	if p.doc.Resolution == nil {
		return Resolution{}, false
	}
	x := *p.doc.Resolution
	if x.Bit != nil {
		x.Bit = new(*x.Bit)
	}
	x.Tables = slices.Clone(x.Tables)
	for i := range x.Tables {
		x.Tables[i].Rows = maps.Clone(x.Tables[i].Rows)
	}
	x.Fields = slices.Clone(x.Fields)
	for i := range x.Fields {
		x.Fields[i].Value = x.Fields[i].Value.Clone()
	}
	return x, true
}

// Every reverse lookup sees the entire table. The reviewed evidence only
// needs rows which can influence the chosen destination or make it ambiguous.
// Table pairs joined by a vendor index retain the complete lookup side.
func (x *Resolution) selected(key string, rows map[string]int64, q Request) map[string]int64 {
	selected := make(map[string]int64)
	port, vlan := q.portIndex(), q.vlanIndex()
	for suffix, value := range rows {
		var keep bool
		switch key {
		case portIfIndex, c2900PortIfIndex, dot1dBasePortIfIndex:
			keep = value == int64(q.Interface)
		case swPortIfIndex:
			keep = value == int64(q.Interface) || value <= 0 || value > math.MaxInt32
		case ifMauIfIndex:
			iface, mau, _ := strings.Cut(suffix, ".")
			keep = decimal(value) != iface || value == int64(q.Interface) && (q.MAU == 0 || mau == decimal(int64(q.MAU)))
		case vtpVLANState:
			keep = strings.HasSuffix(suffix, "."+vlan)
		case hpVLANMemberTagged2, snVLANByPortMemberTagMode:
			keep = strings.HasSuffix(suffix, "."+port)
		case ifStackStatus:
			high, low, _ := strings.Cut(suffix, ".")
			_, tagged := x.Tables[0].Rows[low] // The encapsulation table is walked first.
			// IF-MIB adds boundary rows with a zero endpoint automatically.
			keep = high != "0" && low != "0" && (low == port || tagged)
		default:
			return rows
		}
		if keep {
			selected[suffix] = value
		}
	}
	return selected
}

func (x *Resolution) finish(steps [][]Assignment) {
	x.Fields = slices.DeleteFunc(x.Fields, func(in Input) bool {
		for _, step := range steps {
			for _, a := range step {
				if in.Key == a.Key && in.Index == a.Index {
					return true
				}
			}
		}
		return false
	})
}

// A parsed plan can be reviewed without I/O. Re-run the same planner on
// the exported inputs so that a recomputed digest cannot conceal a deleted
// condition, a different bitmap bit, or a different branch. Only execution's
// independent live Recheck can verify the truth of these observations.
func (d Document) validateResolution(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if d.rule(d.Requests[0]).Resolver == "" {
		if d.Resolution != nil {
			return ErrInvalid
		}
		return nil
	}
	if d.Resolution == nil || len(d.Resolution.Tables) > maxSteps || len(d.Resolution.Fields) > maxSteps {
		return ErrInvalid
	}
	r := resolutionReader{values: map[model.OID]model.Value{objectID: {Kind: model.ObjectID, OID: d.ObjectID}}, tables: make(map[model.OID]map[string]int64)}
	for _, in := range d.Resolution.Fields {
		b, ok := lookup(in.Key)
		oid, err := resolve(b, in.Index)
		if !ok || err != nil {
			return ErrInvalid
		}
		r.values[oid] = in.Value
	}
	for _, table := range d.Resolution.Tables {
		b, ok := lookup(table.Key)
		if !ok || !b.Column {
			return ErrInvalid
		}
		r.tables[model.OID(b.OID)] = table.Rows
	}
	for _, step := range d.Steps {
		for _, a := range step {
			if _, ok := r.values[a.OID]; !ok {
				r.values[a.OID] = a.Before
			}
		}
	}
	fresh, err := d.rebuild(ctx, r)
	if canceled := ctx.Err(); canceled != nil {
		return canceled
	}
	if err != nil {
		return ErrInvalid
	}
	// Non-selected rows contribute only to the live precondition hash.
	fresh.Preconditions = d.Preconditions
	if fresh.Digest() != d.Digest() {
		return ErrInvalid
	}
	return nil
}

type resolutionReader struct {
	values map[model.OID]model.Value
	tables map[model.OID]map[string]int64
}

func (r resolutionReader) Read(_ context.Context, oid model.OID) (model.Value, error) {
	v, ok := r.values[oid]
	if !ok {
		return model.Value{}, ErrInvalid
	}
	return v, nil
}

func (r resolutionReader) Walk(_ context.Context, oid model.OID, emit func(model.Index, model.Value) error) (model.Observation, error) {
	rows, ok := r.tables[oid]
	if !ok {
		return model.Observation{}, ErrInvalid
	}
	for key, n := range rows {
		v := integer(n)
		if n > math.MaxInt32 {
			v = unsigned(n)
		}
		// Preserve the exact BER tag of an original SET destination.
		if before, ok := r.values[oid+"."+model.OID(key)]; ok && before.Kind != model.Missing {
			if count, err := number(before); err != nil || count != n {
				return model.Observation{}, ErrInvalid
			}
			v = before
		}
		if err := emit(model.Index(key), v); err != nil {
			return model.Observation{}, err
		}
	}
	return model.Observation{Completion: model.Complete}, nil
}
