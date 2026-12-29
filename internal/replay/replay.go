// Package replay provides deterministic, immutable SNMP observations.
package replay

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/gatework/snmp/internal/model"
)

// Replay is an immutable, offline collection of previously supplied records.
// model.Completion is supplied by the fixture author; it is never inferred from row count.
type Replay struct {
	values map[model.OID]model.Value
	order  []model.OID
	scopes map[model.OID]model.Completion
	at     time.Time
}

// NewReplay freezes records and explicit column coverage at the observation time.
func NewReplay(records []model.VarBind, scopes map[model.OID]model.Completion, at time.Time) (*Replay, error) {
	r := &Replay{values: make(map[model.OID]model.Value, len(records)), scopes: make(map[model.OID]model.Completion, len(scopes)), at: at}
	for root, status := range scopes {
		o, err := model.ParseOID(string(root))
		if err != nil {
			return nil, err
		}
		if status > model.Unsupported {
			return nil, fmt.Errorf("invalid completion")
		}
		if _, ok := r.scopes[o]; ok {
			return nil, fmt.Errorf("duplicate coverage root %s", o)
		}
		r.scopes[o] = status
	}
	for _, rec := range records {
		o, e := model.ParseOID(string(rec.OID))
		if e != nil {
			return nil, e
		}
		if _, exists := r.values[o]; exists {
			return nil, fmt.Errorf("duplicate record %s", o)
		}
		r.values[o] = rec.Value.Clone()
		r.order = append(r.order, o)
	}
	slices.SortFunc(r.order, compare)
	return r, nil
}

func compare(a, b model.OID) int { return model.CompareArcs(string(a), string(b)) }

// Read returns an independent copy of one recorded instance.
func (r *Replay) Read(ctx context.Context, oid model.OID) (model.Value, error) {
	if err := ctx.Err(); err != nil {
		return model.Value{}, err
	}
	o, e := model.ParseOID(string(oid))
	if e != nil {
		return model.Value{}, e
	}
	v, ok := r.values[o]
	if !ok {
		// A completed strict ancestor proves this instance was absent.
		// A walk rooted at the instance itself only covers descendants.
		if dot := strings.LastIndexByte(string(o), '.'); dot != -1 && r.coverage(o[:dot]) == model.Complete {
			return model.Value{Kind: model.Missing}, model.ErrMissing
		}
		return model.Value{}, model.ErrOfflineMiss
	}
	if v.Kind == model.Missing {
		return v.Clone(), model.ErrMissing
	}
	return v.Clone(), nil
}

// SnapshotTime reports the original observation time.
func (r *Replay) SnapshotTime() time.Time { return r.at }

// Walk treats coverage as explicit input, including for a genuinely empty column.
func (r *Replay) Walk(ctx context.Context, root model.OID, yield func(model.Index, model.Value) error) (model.Observation, error) {
	st := model.Observation{ObservedAt: r.at}
	root, err := model.ParseOID(string(root))
	if err != nil {
		return st, err
	}
	if err = ctx.Err(); err != nil {
		return st, err
	}
	if yield == nil {
		return st, model.ErrMalformed
	}
	st.Completion = r.coverage(root)
	if st.Completion == model.Unsupported {
		return st, model.ErrUnsupported
	}
	prefix := string(root) + "."
	// Descendants are contiguous in numeric OID order, even across 9 and 10.
	start, exact := slices.BinarySearchFunc(r.order, root, compare)
	if exact {
		start++
	}
	for _, oid := range r.order[start:] {
		suffix, ok := strings.CutPrefix(string(oid), prefix)
		if !ok {
			break
		}
		if err = ctx.Err(); err != nil {
			st.Completion = model.Partial
			return st, err
		}
		if err = yield(model.Index(suffix), r.values[oid].Clone()); err != nil {
			st.Completion = model.Partial
			return st, err
		}
	}
	if err = ctx.Err(); err != nil {
		st.Completion = model.Partial
		return st, err
	}
	if st.Completion == model.Unverified {
		return st, model.ErrOfflineMiss
	}
	if st.Completion != model.Complete {
		return st, model.ErrIncomplete
	}
	return st, nil
}

// A prefix inherits the most specific enclosing observation. A narrower
// recording cannot certify the completion of a broader query.
func (r *Replay) coverage(root model.OID) model.Completion {
	for {
		if status, found := r.scopes[root]; found {
			return status
		}
		dot := strings.LastIndexByte(string(root), '.')
		if dot < 0 {
			return model.Unverified
		}
		root = root[:dot]
	}
}

// SortedIndices returns a new slice of keys in numeric suffix order.
func SortedIndices[T any](rows map[model.Index]T) []model.Index {
	keys := make([]model.Index, 0, len(rows))
	for key := range rows {
		keys = append(keys, key)
	}
	slices.SortFunc(keys, func(a, b model.Index) int { return model.CompareArcs(string(a), string(b)) })
	return keys
}
