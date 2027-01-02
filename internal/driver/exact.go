package driver

import (
	"context"
	"fmt"

	"github.com/gatework/snmp/internal/profile"
	"github.com/gatework/snmp/internal/query"
)

// exact starts a projection with the primary instance alone. A missing or
// unverified instance cannot justify reading any secondary objects.
func (c *Client) exact(ctx context.Context, primary Symbol, key Index) *projection {
	t := &projection{reader: c.reader, primary: primary, columns: make(map[Symbol]Sample[map[Index]Field[Value]])}
	t.loadSelection(ctx, primary, query.Selection{Exact: key})
	t.observed = t.columns[primary].ObservedAt
	return t
}

func (t *projection) loadSelection(ctx context.Context, sym Symbol, sel query.Selection) {
	col, err := query.ReadLeaf(ctx, t.reader, t.directory(), sym, sel)
	t.columns[sym] = col
	if err != nil && col.Completion != Unsupported {
		t.issues = append(t.issues, fmt.Errorf("%s: %w", sym, err))
	}
}

// Entity reads one physical component. Only its logical aliases have a
// variable-length result set and require a subtree walk.
func (c *Client) Entity(ctx context.Context, id uint32) (Sample[Entity], error) {
	if !portNumber(id) {
		return Sample[Entity]{}, ErrMalformed
	}
	if err := c.CheckOpen(ctx); err != nil {
		return Sample[Entity]{}, err
	}
	ctx = c.Observation(ctx)
	key := numberKey(id)
	t := c.exact(ctx, entPhysicalClass, key)
	class := t.raw(entPhysicalClass, key)
	if class.State == Present {
		for _, sym := range entityColumns() {
			if err := ctx.Err(); err != nil {
				t.issues = append(t.issues, err)
				break
			}
			sel := query.Selection{Exact: key}
			if sym == entAliasMappingIdentifier {
				sel = query.Selection{Prefix: key}
			}
			t.loadSelection(ctx, sym, sel)
		}
	}
	var out Sample[Entity]
	if class.State == Present || class.State == Invalid {
		out.Data = t.entity(key, id, t.entityAliases()[id])
	}
	out.ObservedAt = t.observed
	var err error
	out.Completion, err = t.outcome(out.Data.ID != 0)
	if err == nil && class.State == Absent {
		err = ErrMissing
	}
	return out, err
}

// exactProjection handles only the two single-key algorithms. Their value
// has one raw source. For serial numbers the class establishes row identity.
func (c *Client) exactProjection(ctx context.Context, name string, key Index) (Sample[[]profile.Row], error) {
	primary := dot1xAuthPaeState
	if name == "chassis.serial" {
		primary = entPhysicalClass
	}
	t := c.exact(ctx, primary, key)
	raw := t.raw(primary, key)
	if raw.State == Unknown {
		return t.finish([]profile.Row(nil))
	}
	if primary == dot1xAuthPaeState {
		state := t.number(primary, key)
		row := projectedNumber(primary, key, state.State, state.Value)
		row.Raw = raw
		return t.finish([]profile.Row{row})
	}
	row := profile.Row{Symbol: entPhysicalSerialNum, Index: key, SourceIndex: key,
		Inputs: []profile.Input{{Symbol: primary, Index: key, Raw: raw}}}
	if raw.State == Present {
		t.loadSelection(ctx, entPhysicalSerialNum, query.Selection{Exact: key})
		row.Raw = t.raw(entPhysicalSerialNum, key)
		row.Value = methodText(t.text(entPhysicalSerialNum, key))
	} else {
		row.Value.State = raw.State
	}
	return t.finish([]profile.Row{row})
}
