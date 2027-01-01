package driver

import (
	"context"
	"errors"
	"slices"
	"strings"

	"github.com/gatework/snmp/internal/model"
	"github.com/gatework/snmp/internal/ports"
	"github.com/gatework/snmp/internal/profile"
	"github.com/gatework/snmp/internal/query"
)

const mauStatus Symbol = "MAU-MIB::ifMauStatus"

// mauDuplex groups MAU attachments by interface. Both columns must use
// exactly the same prefix, including for a single requested interface.
func (r MethodReader) mauDuplex(ctx context.Context, sel query.Selection) (Sample[[]profile.Row], error) {
	if err := checkAlgorithmSelection("ports.mau_duplex", sel); err != nil {
		return Sample[[]profile.Row]{}, err
	}
	prefix := query.Selection{Prefix: sel.Exact}
	types, err := r.source(ctx, mauActiveType, prefix)
	out := Sample[[]profile.Row]{ObservedAt: types.ObservedAt, Completion: types.Completion}
	if len(types.Data) == 0 && types.Completion != Complete {
		return out, err
	}
	states, stateErr := r.source(ctx, mauStatus, prefix)
	if stateErr != nil && !model.Only(stateErr, ErrUnsupported) {
		out.Completion = Partial
		err = errors.Join(err, ErrIncomplete, stateErr)
	}

	// A status-only row may be a competing operational MAU whose type
	// is inaccessible. Include both key sets before selecting anything.
	groups := make(map[Index][]Index)
	add := func(k Index) {
		port, _, _ := strings.Cut(string(k), ".")
		groups[Index(port)] = append(groups[Index(port)], k)
	}
	for k := range types.Data {
		add(k)
	}
	for k := range states.Data {
		if _, ok := types.Data[k]; !ok {
			add(k)
		}
	}
	complete := types.Completion == Complete && states.Completion == Complete && err == nil
	for _, port := range SortedIndices(groups) {
		out.Data = append(out.Data, projectMAUDuplex(port, groups[port], types, states, complete))
	}
	return out, err
}

type mauColumn = Sample[map[Index]Field[Value]]

func mauCell(col mauColumn, k Index) Field[Value] {
	if v, ok := col.Data[k]; ok {
		return v
	}
	if col.Completion == Complete {
		return Field[Value]{State: Absent}
	}
	return Field[Value]{State: Unknown}
}

func projectMAUDuplex(port Index, keys []Index, types, states mauColumn, complete bool) profile.Row {
	slices.SortFunc(keys, func(a, b Index) int { return model.CompareArcs(string(a), string(b)) })
	row := profile.Row{Symbol: mauActiveType, Index: port, Inputs: make([]profile.Input, 0, 2*len(keys))}
	var active Index
	unique := complete
	for _, k := range keys {
		state := mauCell(states, k)
		row.Inputs = append(row.Inputs, profile.Input{Symbol: mauActiveType, Index: k, Raw: mauCell(types, k)}, profile.Input{Symbol: mauStatus, Index: k, Raw: state})
		s := profile.Normalize(state, Integer)
		if s.State != Present {
			unique = false
			continue
		}
		switch s.Value.Int {
		case 3:
			if active != "" {
				unique = false
			}
			active = k
		case 4, 5: // standby and shutdown are explicitly inactive.
		default:
			unique = false
		}
	}
	if !unique || active == "" {
		return row
	}
	row.SourceIndex = active
	row.Raw = mauCell(types, active)
	row.Value.State = row.Raw.State
	if row.Raw.State == Present {
		mode := ports.Type(profile.Normalize(row.Raw, ObjectID).Value.OID).Duplex
		row.Value = methodText(Field[string]{State: mode.State, Value: string(mode.Value)})
	}
	return row
}
