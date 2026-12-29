package change

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/gatework/snmp/internal/model"
)

// Readback records one field observed after an attempted SET.
type Readback struct {
	OID      model.OID
	Expected model.Value
	Actual   model.Value
	Matched  bool
}

// Check compares the observed state to the expected outcome without writing.
// Read errors leave Actual.Kind unknown. A missing instance is a distinct value.
func Check(ctx context.Context, r model.Reader, step []Assignment) ([]Readback, error) {
	out := make([]Readback, len(step))
	var issues []error
	for i, a := range step {
		v, err := read(ctx, r, a.OID)
		out[i] = Readback{OID: a.OID, Expected: a.After.Clone(), Actual: v, Matched: err == nil && compatible(v, a.After) && equal(a.After, v)}
		if !out[i].Matched {
			issues = append(issues, fmt.Errorf("%w: %s", ErrUnverified, a.OID))
		}
		if err != nil {
			issues = append(issues, err)
		}
	}
	return out, errors.Join(issues...)
}

// Final returns the last expected state of each field. Intermediate edits
// to the same field are checked during execution, not during reconciliation.
func (d Document) Final() []Assignment {
	var all []Assignment
	seen := make(map[model.OID]bool)
	for _, effect := range slices.Backward(d.Effects) {
		seen[effect.OID] = true
		all = append(all, Assignment{Key: effect.Key, Index: effect.Index, OID: effect.OID, After: effect.Expected})
	}
	for _, step := range slices.Backward(d.Steps) {
		for _, a := range slices.Backward(step) {
			if !seen[a.OID] {
				seen[a.OID] = true
				all = append(all, a)
			}
		}
	}
	slices.Reverse(all)
	return all
}

// Prepare freshly compares a batch just before transmission. A later phase
// can be satisfied by a previous phase's side effect (e.g. auto-PVID).
func Prepare(ctx context.Context, r model.Reader, step []Assignment, allowSatisfied bool) ([]model.VarBind, error) {
	var out []model.VarBind
	for _, a := range step {
		v, err := read(ctx, r, a.OID)
		if err != nil {
			return nil, errors.Join(ErrConflict, err)
		}
		if allowSatisfied && len(step) == 1 && compatible(v, a.After) && equal(v, a.After) {
			return nil, nil
		}
		if !compatible(v, a.Set) || !equal(v, a.Before) {
			return nil, fmt.Errorf("%w: %s", ErrConflict, a.OID)
		}
		out = append(out, model.VarBind{OID: a.OID, Value: a.Set.Clone()})
	}
	return out, nil
}
