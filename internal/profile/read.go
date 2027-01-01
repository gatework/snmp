package profile

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"math"
	"slices"
	"strconv"

	"github.com/gatework/snmp/internal/model"
	"github.com/gatework/snmp/internal/query"
)

// Input records an original cell contributing to an algorithm's decision.
// Index belongs to Symbol's own table, before any business-key mapping.
type Input struct {
	Symbol model.Symbol
	Index  model.Index
	Raw    model.Field[model.Value]
}

// Row preserves both business identity and original observation, even when
// a vendor table uses another index or an enum with a different meaning.
type Row struct {
	Index, SourceIndex model.Index
	Symbol             model.Symbol
	Raw, Value         model.Field[model.Value]
	Inputs             []Input
}

// Derived reports a present business projection with no single retained
// raw value. Symbol and SourceIndex identify its evidence, not a wire value.
func (r Row) Derived() bool {
	return r.Value.State == model.Present && r.Raw.State == model.Unknown
}

type cells = model.Sample[map[model.Index]model.Field[model.Value]]
type result = model.Sample[[]Row]

// ReadFunc runs the selected leaf in the current device and operation.
type ReadFunc func(ctx context.Context, symbol model.Symbol, sel query.Selection) (model.Sample[map[model.Index]model.Field[model.Value]], error)

// AlgorithmFunc invokes a known native provider without re-entering profile dispatch.
type AlgorithmFunc func(ctx context.Context, name string, sel query.Selection) (model.Sample[[]Row], error)

type readKey struct {
	symbol model.Symbol
	sel    query.Selection
}

type observation struct {
	values cells
	err    error
}

// Within this method all projections see the same column, including
// incomplete observations. A new call starts a new local cache.
func sharedRead(read ReadFunc) ReadFunc {
	cache := make(map[readKey]observation)
	return func(ctx context.Context, s model.Symbol, sel query.Selection) (cells, error) {
		if err := ctx.Err(); err != nil {
			return cells{}, err
		}
		key := readKey{s, sel}
		if value, ok := cache[key]; ok {
			return value.values, value.err
		}
		values, err := read(ctx, s, sel)
		cache[key] = observation{values, err}
		return values, err
	}
}

func (m Method) hasReaders(read ReadFunc, algo AlgorithmFunc) bool {
	for _, b := range m.sources {
		if b.source.Algorithm == "" && read == nil || b.source.Algorithm != "" && algo == nil {
			return false
		}
	}
	return true
}

// Read tries alternatives in declaration order, or keeps each independent
// source for a merge. A partial result is never interpreted as a missing table.
func (m Method) Read(ctx context.Context, sel query.Selection, read ReadFunc, algo AlgorithmFunc) (model.Sample[[]Row], error) {
	return m.ReadWithFallback(ctx, sel, read, algo, nil)
}

// ReadWithFallback reports only actual transitions to the next candidate.
// A merge and a final empty result are not fallbacks.
func (m Method) ReadWithFallback(ctx context.Context, sel query.Selection, read ReadFunc, algo AlgorithmFunc, fallback func(reason string)) (model.Sample[[]Row], error) {
	if err := m.Validate(sel); err != nil {
		if errors.Is(err, model.ErrUnsupported) {
			return result{Completion: model.Unsupported}, err
		}
		return result{}, err
	}
	if !m.hasReaders(read, algo) {
		return result{}, model.ErrMalformed
	}
	fetch := sharedRead(read)
	out := result{Completion: model.Unsupported}
	var issues, missing []error
	var reason string
	for _, b := range m.sources {
		if err := ctx.Err(); err != nil {
			issues = append(issues, err)
			break
		}
		if fallback != nil && !m.desc.Merge && reason != "" {
			fallback(reason)
		}
		sample, err := b.evaluate(ctx, sel, fetch, algo, m.desc.Schema)
		if unsupported(sample, err) {
			reason = "unsupported"
			if err != nil {
				missing = append(missing, err)
			}
			continue
		}
		sample, err = observed(sample, err)
		if !m.desc.Merge {
			if err != nil || !m.desc.FallbackOnEmpty || !empty(sample, sel) {
				return sample, err
			}
			reason = "empty"
			out = sample
			continue
		}
		if out.Completion == model.Unsupported {
			out.Completion = model.Complete
			out.ObservedAt = sample.ObservedAt
		}
		out.Data = append(out.Data, sample.Data...)
		if err != nil {
			issues = append(issues, err)
		}
	}
	if err := errors.Join(issues...); err != nil {
		out.Completion = model.Partial
		return out, errors.Join(model.ErrIncomplete, err)
	}
	if out.Completion == model.Unsupported {
		return out, errors.Join(model.ErrUnsupported, errors.Join(missing...))
	}
	return out, nil
}

// An unsupported marker combined with a transport error or observed data
// is a failed observation. It cannot justify trying another candidate.
func observed(sample result, err error) (result, error) {
	if sample.Completion != model.Complete && err == nil {
		err = model.ErrIncomplete
	}
	if err != nil && (sample.Completion == model.Complete || sample.Completion == model.Unsupported) {
		sample.Completion = model.Partial
	}
	return sample, err
}

func unsupported(sample result, err error) bool {
	return sample.Completion == model.Unsupported && len(sample.Data) == 0 && (err == nil || model.Only(err, model.ErrUnsupported))
}

// Exact GET misses say nothing about support for the containing table.
func empty(s result, sel query.Selection) bool {
	return s.Completion == model.Complete && sel == (query.Selection{}) &&
		(len(s.Data) == 0 || len(s.Data) == 1 && s.Data[0].SourceIndex == "" && s.Data[0].Value.State == model.Absent)
}

func (b boundSource) evaluate(ctx context.Context, sel query.Selection, read ReadFunc, algo AlgorithmFunc, typ Schema) (result, error) {
	if b.source.Algorithm != "" {
		return algo(ctx, b.source.Algorithm, sel)
	}
	selected := sel
	if b.source.IndexBy != "" {
		selected = query.Selection{}
	}
	raw, err := read(ctx, b.source.Symbol, selected)
	out := result{Completion: raw.Completion, ObservedAt: raw.ObservedAt}
	if len(raw.Data) == 0 {
		return out, err
	}
	var links cells
	if b.source.IndexBy != "" {
		var linkErr error
		links, linkErr = read(ctx, b.source.IndexBy, query.Selection{})
		err = errors.Join(err, linkErr)
		if links.Completion != model.Complete {
			err = errors.Join(err, model.ErrIncomplete)
		}
	}
	rows, projectionErr := b.project(raw, links, sel, typ)
	out.Data = rows
	if err = errors.Join(err, projectionErr); err != nil {
		out.Completion = model.Partial
		return out, fmt.Errorf("%s: %w", b.source.Symbol, errors.Join(model.ErrIncomplete, err))
	}
	return out, nil
}

func (b boundSource) project(raw, links cells, sel query.Selection, typ Schema) ([]Row, error) {
	keys := slices.SortedFunc(maps.Keys(raw.Data), func(a, b model.Index) int { return model.CompareArcs(string(a), string(b)) })
	var rows []Row
	var issue error
	for _, key := range keys {
		idx := key
		if b.source.IndexBy != "" {
			var ok bool
			idx, ok = portIndex(links.Data[key])
			if !ok {
				issue = fmt.Errorf("%s missing or invalid association: %w", b.source.IndexBy, model.ErrMalformed)
			}
			if sel.Exact != "" && idx != sel.Exact {
				continue
			}
		}
		field := raw.Data[key]
		rawCell := field
		rawCell.Value = field.Value.Clone()
		value := b.normalize(field, typ.Kind)
		if typ.Column && idx == "" {
			value = model.Field[model.Value]{State: model.Invalid}
		} else if value.State == model.Invalid {
			issue = model.ErrMalformed
		}
		rows = append(rows, Row{Index: idx, SourceIndex: key, Symbol: b.source.Symbol, Raw: rawCell, Value: value})
	}
	return rows, issue
}

func portIndex(field model.Field[model.Value]) (model.Index, bool) {
	v, err := query.Uint64(field.Value)
	if field.State != model.Present || err != nil || v == 0 || v > math.MaxInt32 {
		return "", false
	}
	return model.Index(strconv.FormatUint(v, 10)), true
}

func (b boundSource) normalize(field model.Field[model.Value], kind model.Kind) model.Field[model.Value] {
	v := field.Value.Clone()
	if field.State != model.Present {
		return model.Field[model.Value]{State: field.State, Value: v}
	}
	// Some replay readers omitted the BER tag and provided a losslessly
	// convertible integer. Preserve the original in Raw.
	if v.BERType == 0 {
		switch {
		case v.Kind == model.ObjectID:
			canonical, err := model.ParseOID(string(v.OID))
			if err != nil {
				return model.Field[model.Value]{State: model.Invalid}
			}
			v.OID = canonical
		case v.Kind == model.Unsigned && v.Uint <= math.MaxInt32 && (kind == model.Integer || b.labels != nil):
			v = model.Value{Kind: model.Integer, Int: int64(v.Uint)}
		case v.Kind == model.Integer && v.Int >= 0 && kind == model.Unsigned:
			v = model.Value{Kind: model.Unsigned, Uint: uint64(v.Int)}
		}
	}
	if b.labels != nil {
		text, ok := b.labels[v.Int]
		if !ok || v.Kind != model.Integer {
			return model.Field[model.Value]{State: model.Invalid}
		}
		v = model.Value{Kind: model.Octets, Bytes: []byte(text)}
	}
	if v.Kind != kind {
		return model.Field[model.Value]{State: model.Invalid}
	}
	return model.Field[model.Value]{State: model.Present, Value: v}
}

// Normalize returns the value described by a leaf's SMI type. The caller
// retains the original storage kind and OID spelling as raw evidence.
func Normalize(field model.Field[model.Value], kind model.Kind) model.Field[model.Value] {
	return (boundSource{}).normalize(field, kind)
}
