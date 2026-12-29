package driver

import (
	"context"
	"fmt"

	"github.com/gatework/snmp/internal/inventory"
	"github.com/gatework/snmp/internal/model"
	"github.com/gatework/snmp/internal/query"
)

// Components preserves vendor table identity separately from entPhysicalIndex.
func (c *Client) Components(ctx context.Context) (Sample[[]inventory.Component], error) {
	if err := c.CheckOpen(ctx); err != nil {
		return Sample[[]inventory.Component]{}, err
	}
	ctx = c.Observation(ctx)
	t := &projection{reader: c.reader, columns: make(map[Symbol]Sample[map[Index]Field[Value]])}
	var rows []inventory.Component
	switch c.Provider(ctx, "chassis") {
	case "layer3.f5os":
		rows = t.f5Components(ctx)
	case "layer3.foundry":
		rows = t.foundryComponents(ctx)
	default:
		return Sample[[]inventory.Component]{Completion: Unsupported}, ErrUnsupported
	}
	return finishProjection(t, rows)
}

// componentColumns applies the selected catalog layout to each column. An
// unsupported optional column leaves its fields unknown. Missing recordings,
// interrupted walks and malformed data all preserve the error and useful rows.
func (t *projection) componentColumns(ctx context.Context, symbols ...Symbol) {
	for _, sym := range symbols {
		if err := ctx.Err(); err != nil {
			t.issues = append(t.issues, err)
			return
		}
		spec := query.Column[Value]{Symbol: sym, Decode: func(v Value) (Value, error) { return v.Clone(), nil }}
		col, err := query.ReadColumn(ctx, t.reader, t.directory(), spec)
		t.columns[sym] = col
		if t.primary == "" || t.columns[t.primary].Completion == Unsupported ||
			t.columns[t.primary].Completion == Unverified && col.Completion == Complete {
			t.primary = sym
			t.observed = col.ObservedAt
		}
		if err != nil && !(col.Completion == Unsupported && model.Only(err, ErrUnsupported)) {
			t.issues = append(t.issues, fmt.Errorf("%s: %w", sym, err))
		}
	}
}
