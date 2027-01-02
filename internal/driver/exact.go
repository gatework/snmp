package driver

import (
	"context"
	"fmt"

	"github.com/gatework/snmp/internal/query"
)

// projectLeaf applies the same MIB constraints to a column and its instances.
// A missing or invalid primary cannot establish a join with another table.
func (c *Client) projectLeaf(ctx context.Context, primary Symbol, sel query.Selection) *projection {
	t := &projection{reader: c.reader, primary: primary, columns: make(map[Symbol]Sample[map[Index]Field[Value]])}
	t.loadSelection(ctx, primary, sel)
	t.observed = t.columns[primary].ObservedAt
	return t
}

// Optional columns may be unavailable. Preserve the primary exception for
// the caller, including a protocol noSuchObject distinct from a local miss.
func (t *projection) loadSelection(ctx context.Context, sym Symbol, sel query.Selection) {
	if err := t.readSelection(ctx, sym, sel); err != nil {
		if t.columns[sym].Completion != Unsupported {
			t.issues = append(t.issues, err)
		} else if sym == t.primary {
			t.primaryErr = err
		}
	}
}

func (t *projection) readSelection(ctx context.Context, sym Symbol, sel query.Selection) error {
	col, err := query.ReadLeaf(ctx, t.reader, t.directory(), sym, sel)
	t.columns[sym] = col
	// ReadLeaf already identifies the object in exact GET failures.
	if err != nil && sel.Exact == "" {
		return fmt.Errorf("%s: %w", sym, err)
	}
	return err
}

func (t *projection) hasPrimaryRow() bool {
	for _, row := range t.columns[t.primary].Data {
		if row.State == Present {
			return true
		}
	}
	return false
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
	t := c.entityProjection(ctx, query.Selection{Exact: key})
	class := t.raw(entPhysicalClass, key)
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
