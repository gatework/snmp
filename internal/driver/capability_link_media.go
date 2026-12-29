package driver

import (
	"context"
	"fmt"

	"github.com/gatework/snmp/internal/ports"
)

const (
	mauInterface      Symbol = "MAU-MIB::ifMauIfIndex"
	mauActiveType     Symbol = "MAU-MIB::ifMauType"
	mauConfiguredType Symbol = "MAU-MIB::ifMauDefaultType"
	mauAuto           Symbol = "MAU-MIB::ifMauAutoNegAdminStatus"
	mauAdvertisedBits Symbol = "MAU-MIB::ifMauAutoNegCapAdvertised"
)

// Media preserves the MAU's compound identity. A mismatched index invalidates
// only the offending row and leaves the remainder usable as a partial sample.
func (c *Client) Media(ctx context.Context) (Sample[[]ports.Media], error) {
	ctx = c.operation(ctx)
	t := c.nativeProjection(ctx, mauInterface, mauActiveType, mauConfiguredType, mauAuto)
	if col := t.columns[mauConfiguredType]; len(t.columns[mauInterface].Data) != 0 && len(col.Data) == 0 &&
		(col.Completion == Complete || col.Completion == Unsupported) {
		c.loadNative(ctx, t, mauAdvertisedBits)
	}
	var rows []ports.Media
	for _, k := range t.keys() {
		parts, err := indexParts(k, 2)
		id := t.port(mauInterface, k)
		if err != nil || id.State != Present || parts[0] != uint32(id.Value) || !portNumber(parts[1]) {
			t.invalid(mauInterface, k)
			continue
		}
		rows = append(rows, ports.Media{
			Key:             ports.MediaKey{Interface: id.Value, Index: ports.MAUIndex(parts[1])},
			Active:          cell(t, mauActiveType, k, medium),
			Configured:      cell(t, mauConfiguredType, k, medium),
			AutoNegotiation: cell(t, mauAuto, k, securityTruth),
			Advertised:      t.number(mauAdvertisedBits, k),
		})
	}
	return finishProjection(t, rows)
}

func medium(v Value) (ports.MediaType, error) {
	oid, err := objectID(v)
	if err != nil {
		return ports.MediaType{}, err
	}
	return ports.Type(oid), nil
}

// Stack drops the zero sentinel used to indicate either end of a stack.
func (c *Client) Stack(ctx context.Context) (Sample[[]ports.StackLink], error) {
	t := project(c.operation(ctx), c.reader, ifStackStatus)
	var rows []ports.StackLink
	for _, k := range t.keys() {
		p, err := indexParts(k, 2)
		if err != nil || p[0] > 2147483647 || p[1] > 2147483647 || p[0] == p[1] {
			t.invalid(ifStackStatus, k)
			continue
		}
		if p[0] == 0 || p[1] == 0 || t.number(ifStackStatus, k).Value != 1 {
			continue
		}
		rows = append(rows, ports.StackLink{Higher: IfIndex(p[0]), Lower: IfIndex(p[1])})
	}
	return finishProjection(t, rows)
}

// nativeProjection reads only columns whose index metadata is available in
// the pinned schema. Incomplete primaries still retain their observed rows.
func (c *Client) nativeProjection(ctx context.Context, primary Symbol, others ...Symbol) *projection {
	t := &projection{reader: c.reader, primary: primary, columns: make(map[Symbol]Sample[map[Index]Field[Value]])}
	c.loadNative(ctx, t, primary)
	t.observed = t.columns[primary].ObservedAt
	if len(t.columns[primary].Data) > 0 {
		for _, s := range others {
			if ctx.Err() != nil {
				t.issues = append(t.issues, ctx.Err())
				break
			}
			c.loadNative(ctx, t, s)
		}
	}
	return t
}

func (c *Client) loadNative(ctx context.Context, t *projection, symbol Symbol) {
	col, err := c.strategyColumn(ctx, symbol)
	t.columns[symbol] = col
	if err != nil && col.Completion != Unsupported {
		t.issues = append(t.issues, fmt.Errorf("%s: %w", symbol, err))
	}
}
