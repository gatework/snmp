package change

import (
	"context"
	"errors"
	"maps"

	"github.com/gatework/snmp/internal/model"
)

// Every boundary uses a new reader. A complete lookup is required even if
// the approved instance still exists, since another row may now match too.
func (d Document) checkTarget(ctx context.Context, r model.Reader, completed int) (int, error) {
	x := d.Resolution
	if x == nil {
		return 0, nil
	}
	p := planner{reader: r, observed: make(map[model.OID]model.Value)}
	cost := 0
	if x.Resolver == "bayhub" {
		// The board-number conversion depends on the hub model.
		id, err := Identity(ctx, r)
		if err != nil || id != d.ObjectID {
			return 0, errors.Join(ErrConflict, err)
		}
		cost++
	}
	for _, source := range x.Tables {
		rows := p.table(ctx, source.Key, source.Key == extremeVLANEncapsIfTag)
		if p.err != nil {
			return 0, errors.Join(ErrConflict, p.err)
		}
		current := x.selected(source.Key, rows, d.Requests[0])
		if !maps.Equal(current, d.expectedRows(source, completed)) {
			return 0, ErrConflict
		}
		cost++ // At least one request per walk.
		if source.Key == swPortIfIndex {
			// The C1900 uses GETNEXT including a final terminal probe.
			cost += len(rows)
		}
	}
	for _, field := range x.Fields {
		if !d.guard(field, completed) {
			continue
		}
		value := p.get(ctx, field.Key, field.Index)
		if p.err != nil {
			return 0, errors.Join(ErrConflict, p.err)
		}
		cost++
		// A stack's operational duplex can change as a result of enabling
		// negotiation. Its presence is the prerequisite, not its old value.
		if field.Key == dot3StatsDuplexStatus && value.Kind == model.Integer {
			continue
		}
		if !equal(value, field.Value) || !compatible(value, field.Value) {
			return 0, ErrConflict
		}
	}
	return cost, nil
}

// Only explicitly reviewed row transitions may change a mapping between
// phases. In particular an Extreme PVID move removes stack links before it
// adds the new one. Comparing to the initial table would reject step two.
func (d Document) expectedRows(source Mapping, completed int) map[string]int64 {
	switch source.Key {
	case ifStackStatus, hpVLANMemberTagged2, snVLANByPortMemberTagMode:
	default:
		return source.Rows
	}
	rows := maps.Clone(source.Rows)
	for _, step := range d.Steps[:completed] {
		for _, a := range step {
			if source.Key == snVLANByPortMemberTagMode && a.Key == snVLANByPortMemberRowStatus && a.After.Kind == model.Missing {
				// The tag column disappears together with its membership row.
				delete(rows, a.Index)
			}
			if a.Key != source.Key {
				continue
			}
			if a.After.Kind == model.Missing {
				delete(rows, a.Index)
			} else {
				rows[a.Index] = a.After.Int
			}
		}
	}
	return rows
}

// Fields with a reviewed side effect are verified against their postcondition
// instead of requiring their previous value beyond the transition.
func (d Document) guard(field Input, completed int) bool {
	if field.Key == ifMauDefaultType || field.Key == ifMauAutoNegAdminStatus {
		return false // mediaGuard also checks the preserved field after the SET.
	}
	if completed == 0 {
		return true
	}
	if field.Key == rcVLANID && d.Requests[0].Action == DeleteVLAN {
		return false
	}
	if field.Key == dot1qVLANStaticEgressPorts && d.Resolution.Resolver == "arista" {
		return false
	}
	for _, e := range d.Effects {
		if field.Key == e.Key && field.Index == e.Index {
			// Extreme may remove a tagged membership before moving the PVID.
			// The old untagged bitmap remains authoritative until that move.
			for _, step := range d.Steps[:completed] {
				if step[0].Key == dot1qPvid {
					return false
				}
			}
		}
	}
	return true
}
