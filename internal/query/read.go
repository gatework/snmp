// Package query resolves SMI symbols and collects typed observations.
package query

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/gatework/snmp/internal/collect"
	"github.com/gatework/snmp/internal/mib"
	"github.com/gatework/snmp/internal/model"
	"github.com/gatework/snmp/internal/protocol"
)

// Resolver maps a symbol to a scalar instance or column root.
type Resolver interface {
	Resolve(s model.Symbol) (model.OID, error)
}

// Decoder handles ASN.1 types without exposing implementation-specific values.
type Decoder[T any] func(model.Value) (T, error)

// Scalar binds a scalar instance to its decoder.
type Scalar[T any] struct {
	Symbol model.Symbol
	Decode Decoder[T]
}

// Column binds a column root to its cell decoder.
type Column[T any] struct {
	Symbol model.Symbol
	Decode Decoder[T]
}

// A numeric Registry has no SMI information. A Catalog can additionally
// reject mistaken GETs on column roots and walks over scalar instances.
func resolveObject(reg Resolver, s model.Symbol, column bool) (model.OID, func(model.Index) error, error) {
	root, err := reg.Resolve(s)
	if err != nil {
		return "", nil, err
	}
	if dir, ok := reg.(interface {
		Check(symbol model.Symbol, column bool) (func(model.Index) error, error)
	}); ok {
		check, e := dir.Check(s, column)
		return root, check, e
	}
	return root, nil, nil
}

// Catalog-backed projections can relax an INDEX layout without losing the
// declared wire type. A numeric registry leaves decoding to its caller.
func smiType(reg Resolver, symbol model.Symbol) string {
	if dir, ok := reg.(interface {
		Lookup(name model.Symbol) (mib.Object, bool)
	}); ok {
		obj, _ := dir.Lookup(symbol)
		return obj.Type
	}
	return ""
}

// Resolve the wire type once per column. Untagged recordings continue to
// use the domain decoder, including its legacy integer representations.
func (decode Decoder[T]) checked(typ string) Decoder[T] {
	if typ == "" {
		return decode
	}
	wire, supported := protocol.LookupWireType(typ)
	return func(v model.Value) (T, error) {
		if v.BERType != 0 && (!supported || !wire.Accepts(v)) {
			var zero T
			return zero, model.ErrMalformed
		}
		return decode(v)
	}
}

// A borrowed reader may ignore cancellation or return a missing instance
// alongside it. Never turn either case into a conclusive observation.
func readExact(ctx context.Context, r model.Reader, oid model.OID) (model.Value, error) {
	if err := ctx.Err(); err != nil {
		return model.Value{}, err
	}
	v, err := r.Read(ctx, oid)
	if cancel := ctx.Err(); cancel != nil && !errors.Is(err, cancel) {
		err = errors.Join(err, cancel)
	}
	if protocol.NoSuchObject(v) && (err == nil || model.OnlyMissing(err)) {
		return v, model.ErrNoSuchObject
	}
	return v, err
}

// Get resolves a scalar and distinguishes an explicit absence from a failed request.
func Get[T any](ctx context.Context, r model.Reader, reg Resolver, spec Scalar[T]) (model.Field[T], error) {
	if model.IsNil(reg) {
		return model.Field[T]{}, model.ErrMalformed
	}
	o, _, e := resolveObject(reg, spec.Symbol, false)
	if e != nil {
		return model.Field[T]{}, e
	}
	instance := Instance{OID: o, Type: smiType(reg, spec.Symbol)}
	field, missing, err := instance.read(ctx, r, spec.Decode)
	if observer := ObserverFrom(ctx); observer != nil {
		src := Source{Symbol: spec.Symbol, Completion: model.Complete, Rows: 1, Err: err, NoSuchInstance: missing}
		switch {
		case model.Only(err, model.ErrUnsupported):
			src.Completion, src.Rows = model.Unsupported, 0
		case err != nil:
			src.Completion = model.Partial
			if field.State == model.Unknown {
				src.Rows = 0
			}
		}
		observer.Observed(src)
	}
	return field, err
}

// Instance is a resolved scalar or fixed column instance. A device binding
// has already checked its full suffix against the active catalog.
type Instance struct {
	OID  model.OID
	Type string
}

// Read distinguishes an unavailable object from an absent instance.
func (i Instance) Read[T any](ctx context.Context, r model.Reader, decode Decoder[T]) (model.Field[T], error) {
	field, _, err := i.read(ctx, r, decode)
	return field, err
}

// Only an explicit exception is NoSuchInstance evidence for a method trace.
func (i Instance) read[T any](ctx context.Context, r model.Reader, decode Decoder[T]) (model.Field[T], bool, error) {
	if decode == nil || model.IsNil(r) {
		return model.Field[T]{}, false, model.ErrMalformed
	}
	v, e := readExact(ctx, r, i.OID)
	if model.OnlyMissing(e) || e == nil && v.Kind == model.Missing {
		return model.Field[T]{State: model.Absent}, protocol.NoSuchInstance(v), nil
	}
	if e != nil {
		return model.Field[T]{}, false, e
	}

	data, e := decode.checked(i.Type)(v)
	if e != nil {
		return model.Field[T]{State: model.Invalid}, false, e
	}
	return model.Field[T]{Value: data, State: model.Present}, false, nil
}

// ReadColumn preserves partial results with a non-nil error.
func ReadColumn[T any](ctx context.Context, r model.Reader, reg Resolver, spec Column[T]) (model.Sample[map[model.Index]model.Field[T]], error) {
	out := model.Sample[map[model.Index]model.Field[T]]{Data: make(map[model.Index]model.Field[T])}
	if model.IsNil(reg) {
		return out, model.ErrMalformed
	}
	root, check, err := resolveObject(reg, spec.Symbol, true)
	if err != nil {
		return out, err
	}
	if spec.Decode == nil || model.IsNil(r) {
		return out, model.ErrMalformed
	}
	spec.Decode = spec.Decode.checked(smiType(reg, spec.Symbol))
	out, err = spec.bind(root, check).read(ctx, r)
	if observer := ObserverFrom(ctx); observer != nil {
		observer.Observed(Source{Symbol: spec.Symbol, Completion: out.Completion, Rows: len(out.Data), Err: err})
	}
	return out, err
}

// Typed projections and dynamic reads share one streaming traversal. Rebuild
// complete INDEX keys before validating or joining an indexed subtree.
type boundColumn[T any] struct {
	root            model.OID
	symbol          model.Symbol
	prefix          model.Index
	check           func(model.Index) error
	decode          func(model.Value) (model.Field[T], error)
	limitWithPrefix int
}

func (spec Column[T]) bind(root model.OID, check func(model.Index) error) boundColumn[T] {
	return boundColumn[T]{root: root, symbol: spec.Symbol, check: check, decode: spec.field}
}

func (spec Column[T]) field(v model.Value) (model.Field[T], error) {
	if protocol.NoSuchObject(v) {
		return model.Field[T]{}, model.ErrNoSuchObject
	}
	if v.Kind == model.Missing {
		return model.Field[T]{State: model.Absent}, nil
	}
	x, err := spec.Decode(v)
	if err != nil {
		return model.Field[T]{State: model.Invalid}, err
	}
	return model.Field[T]{Value: x, State: model.Present}, nil
}

func (b boundColumn[T]) read(ctx context.Context, r model.Reader) (model.Sample[map[model.Index]model.Field[T]], error) {
	var op *collect.Operation
	if source, ok := r.(interface {
		Bind(ctx context.Context) (context.Context, *collect.Operation)
	}); ok {
		ctx, op = source.Bind(ctx)
		r = op
	}
	out, retry, err := b.walk(ctx, r.Walk)
	// A broken bulk response can be retried as GETNEXT, but never mix
	// rows across attempts or grant a second transport budget.
	if op != nil && retry && ctx.Err() == nil && op.CanRestart(b.root) {
		next, _, second := b.walk(ctx, op.Restart)
		if second == nil {
			return next, nil
		}
		// Keep the best single attempt, never a union of two observations.
		if len(next.Data) > len(out.Data) {
			out = next
		}
		out.Completion = model.Partial
		return out, errors.Join(err, second)
	}
	return out, err
}

// walk keeps retry eligibility separate from the errors visible to callers.
func (b boundColumn[T]) walk(ctx context.Context, walk func(context.Context, model.OID, func(model.Index, model.Value) error) (model.Observation, error)) (model.Sample[map[model.Index]model.Field[T]], bool, error) {
	out := model.Sample[map[model.Index]model.Field[T]]{Data: make(map[model.Index]model.Field[T])}
	if err := ctx.Err(); err != nil {
		return out, false, errors.Join(model.ErrIncomplete, err)
	}
	var issue error
	var prev model.Index
	remaining := model.MaxArcs - strings.Count(string(b.root), ".") - 1
	// Reserve the exact GET row on every attempt. Wait for an actual
	// descendant before declaring overflow: a legitimate end still fits.
	count := 1
	status, err := walk(ctx, b.root, func(index model.Index, v model.Value) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if b.limitWithPrefix > 0 && count >= b.limitWithPrefix {
			issue = errors.Join(issue, protocol.ErrBudgetExceeded)
			return issue
		}
		count++
		if !model.ValidIndex(index, remaining) || (prev != "" && model.CompareArcs(string(prev), string(index)) >= 0) {
			issue = fmt.Errorf("%w: invalid or non-increasing index %s", model.ErrMalformed, index)
			return issue
		}
		// A canonical increasing suffix is safe to advance past even if
		// it violates this column's INDEX. Omit the unjoinable row, retain
		// the first issue, and keep later valid observations.
		prev = index
		if b.prefix != "" {
			index = b.prefix + "." + index
		}
		if b.check != nil {
			if e := b.check(index); e != nil {
				if issue == nil {
					issue = fmt.Errorf("%s.%s: %w", b.symbol, index, e)
				}
				return nil
			}
		}
		field, e := b.decode(v)
		out.Data[index] = field
		if e != nil && issue == nil {
			issue = fmt.Errorf("%s.%s: %w", b.symbol, index, e)
		}
		return nil
	})
	out.ObservedAt = status.ObservedAt
	out.Completion = status.Completion
	return finishColumn(ctx, out, err, issue)
}

func finishColumn[T any](ctx context.Context, out model.Sample[map[model.Index]model.Field[T]], err, issue error) (model.Sample[map[model.Index]model.Field[T]], bool, error) {
	if cancel := ctx.Err(); cancel != nil && !errors.Is(err, cancel) {
		err = errors.Join(err, cancel)
	}
	// Unsupported is eligible for fallback only when it is the sole
	// outcome. A borrowed Reader can deliver rows, or return a second
	// failure, even when its final observation is marked Unsupported.
	if out.Completion == model.Unsupported {
		if len(out.Data) == 0 && issue == nil && (err == nil || model.Only(err, model.ErrUnsupported)) {
			if model.Only(err, model.ErrNoSuchObject) {
				return out, false, model.ErrNoSuchObject
			}
			return out, false, model.ErrUnsupported
		}
		out.Completion = model.Partial
		return out, false, errors.Join(model.ErrIncomplete, model.ErrUnsupported, err, issue)
	}
	if issue != nil || (err != nil && out.Completion == model.Complete) {
		out.Completion = model.Partial
	}
	if out.Completion != model.Complete {
		retry := issue == nil && out.Completion == model.Partial && protocol.CanRetryBulk(err)
		return out, retry, errors.Join(model.ErrIncomplete, err, issue)
	}
	return out, false, nil
}
