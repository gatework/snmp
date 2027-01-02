package query

import (
	"context"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/gatework/snmp/internal/collect"
	"github.com/gatework/snmp/internal/model"
	"github.com/gatework/snmp/internal/protocol"
	"github.com/gatework/snmp/internal/schema"
)

type leafRows = map[model.Index]model.Field[model.Value]
type leafSample = model.Sample[leafRows]

// ReadLeaf reads a metadata-validated scalar or column. A scalar has the
// empty key. Every column key is a complete suffix, even for a prefix query.
// Invalid values retain their raw representation and never count as present.
func ReadLeaf(ctx context.Context, r model.Reader, dir schema.Catalog, s model.Symbol, sel Selection) (model.Sample[map[model.Index]model.Field[model.Value]], error) {
	out, err := readLeaf(ctx, r, dir, s, sel)
	if observer := ObserverFrom(ctx); observer != nil {
		observer.Observed(Source{Symbol: s, Selection: sel, Completion: out.Completion, Rows: len(out.Data),
			NoSuchInstance: protocol.NoSuchInstance(out.Data[sel.Exact].Value), Err: err})
	}
	return out, err
}

func readLeaf(ctx context.Context, r model.Reader, dir schema.Catalog, s model.Symbol, sel Selection) (leafSample, error) {
	out := leafSample{Data: make(leafRows)}
	if err := ctx.Err(); err != nil {
		return out, err
	}
	b, err := bindLeaf(dir, s, sel)
	if err != nil {
		if errors.Is(err, model.ErrUnsupported) {
			out.Completion = model.Unsupported
		}
		return out, err
	}
	if model.IsNil(r) {
		return out, model.ErrMalformed
	}
	// A prefix ending in an empty IMPLIED component can require both an
	// exact GET and a walk. Pin one budget and operation across both.
	if source, ok := r.(interface {
		Bind(ctx context.Context) (context.Context, *collect.Operation)
	}); ok {
		var op *collect.Operation
		ctx, op = source.Bind(ctx)
		r = op
	}
	if !b.object.Column || sel.Exact != "" {
		return b.readOne(ctx, r, sel.Exact)
	}
	if sel.Prefix == "" || b.check(sel.Prefix) != nil {
		return b.walk(ctx, r, false)
	}
	first, firstErr := b.readOne(ctx, r, sel.Prefix)
	row := first.Data[sel.Prefix]
	// Keep valid descendants when the exact recording was omitted or
	// malformed. A transport failure or cancellation stops the operation.
	if firstErr != nil && row.State != model.Invalid && !model.Only(firstErr, model.ErrOfflineMiss) {
		return first, firstErr
	}
	included := row.State == model.Present || row.State == model.Invalid
	out, err = b.walk(ctx, r, included)
	if included {
		out.Data[sel.Prefix] = row
	}
	if firstErr != nil || err != nil && row.State == model.Present {
		if len(out.Data) > 0 || out.Completion != model.Unverified {
			out.Completion = model.Partial
		}
		err = errors.Join(model.ErrIncomplete, firstErr, err)
	}
	return out, err
}

func (b leaf) readOne(ctx context.Context, r model.Reader, key model.Index) (leafSample, error) {
	out := leafSample{Data: make(leafRows), ObservedAt: time.Now().UTC()}
	if source, ok := r.(interface{ SnapshotTime() time.Time }); ok {
		out.ObservedAt = source.SnapshotTime()
	}
	v, err := readExact(ctx, r, b.root)
	if model.OnlyMissing(err) || err == nil && v.Kind == model.Missing {
		out.Data[key] = model.Field[model.Value]{Value: v.Clone(), State: model.Absent}
		out.Completion = model.Complete
		return out, nil
	}
	if err != nil {
		if model.Only(err, model.ErrUnsupported) {
			out.Completion = model.Unsupported
		}
		return out, fmt.Errorf("%s: %w", b.symbol, err)
	}
	out.Completion = model.Complete
	cell, err := b.field(v)
	if err != nil {
		out.Completion = model.Partial
		err = fmt.Errorf("%s: %w", b.symbol, err)
	}
	out.Data[key] = cell
	return out, err
}

func (b leaf) walk(ctx context.Context, r model.Reader, included bool) (leafSample, error) {
	column := boundColumn[model.Value]{
		root: b.root, symbol: b.symbol, prefix: b.selection.Prefix, check: b.check, decode: b.field,
	}
	if source, ok := r.(interface{ ColumnLimit() int }); included && ok {
		column.limitWithPrefix = source.ColumnLimit()
	}
	return column.read(ctx, r)
}

func (b leaf) field(v model.Value) (model.Field[model.Value], error) {
	cell := model.Field[model.Value]{Value: v.Clone(), State: model.Present}
	if protocol.NoSuchObject(v) {
		cell.State = model.Unknown
		return cell, model.ErrNoSuchObject
	}
	if v.Kind == model.Missing {
		cell.State = model.Absent
		return cell, nil
	}
	if !b.valid(v) {
		cell.State = model.Invalid
		return cell, fmt.Errorf("invalid %s: %w", b.object.Type, model.ErrMalformed)
	}
	return cell, nil
}

func (b leaf) valid(v model.Value) bool {
	if !b.wire.Accepts(v) {
		return false
	}
	if b.enums != nil {
		n := v.Int
		if v.Kind == model.Unsigned {
			// Accepts has already checked legacy untagged integers.
			n = int64(v.Uint)
		}
		if !b.enums[n] {
			return false
		}
	}
	if len(b.object.Ranges) == 0 {
		return true
	}
	var n int64
	switch v.Kind {
	case model.Integer:
		n = v.Int
	case model.Unsigned:
		if v.Uint > math.MaxInt64 {
			return false
		}
		n = int64(v.Uint)
	case model.Address, model.Octets:
		n = int64(len(v.Bytes))
	case model.ObjectID:
		n = int64(strings.Count(strings.TrimPrefix(string(v.OID), "."), ".") + 1)
	case model.UnknownKind, model.Missing:
		return false
	}
	for _, bounds := range b.object.Ranges {
		if n >= bounds[0] && n <= bounds[1] {
			return true
		}
	}
	return false
}
