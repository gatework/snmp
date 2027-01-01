package change

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/gatework/snmp/internal/model"
)

// State describes the outcome of one reviewed SET batch.
type State string

const (
	// Pending means no SET was attempted.
	Pending State = "pending"
	// Satisfied means an earlier batch already supplied the value.
	Satisfied State = "satisfied"
	// Verified means all expected fields matched the readback.
	Verified State = "verified"
	// Uncertain requires reconciliation before any new decision.
	Uncertain State = "uncertain"
)

// Step reports an attempted or pending batch in plan order.
type Step struct {
	State     State
	Attempted bool
	Readback  []Readback
}

// Result retains per-batch results even when a later batch failed.
// Final describes the complete business outcome independently of step history.
// Verify leaves Steps empty, since it cannot establish execution history.
type Result struct {
	Digest              string
	Final               State
	NeedsReconciliation bool
	Steps               []Step
	Readback            []Readback
}

// Executor uses a single operation budget with a fresh cache at each boundary.
// SetOnce reports whether a transmission was attempted, even on error.
type Executor struct {
	Fresh   func() model.Reader
	SetOnce func(context.Context, []model.VarBind, int) (bool, error)
}

// Execute re-resolves approved operations and only sends the rebuilt bindings.
func (e Executor) Execute(ctx context.Context, plan Plan) (Result, error) {
	doc, err := plan.doc.Recheck(ctx, e.Fresh())
	if err != nil {
		return Result{Digest: plan.Digest(), Final: Pending}, err
	}
	return e.executeSteps(ctx, doc)
}

func (e Executor) executeSteps(ctx context.Context, doc Document) (Result, error) {
	out := Result{Digest: doc.Digest(), Final: Pending, Steps: make([]Step, len(doc.Steps))}
	for i := range out.Steps {
		out.Steps[i].State = Pending
	}
	var final []Assignment
	if len(doc.Steps) > 1 || len(doc.Effects) > 0 {
		final = doc.Final()
	}
	for i, step := range doc.Steps {
		bindings, targetReads, err := doc.prepare(ctx, e.Fresh(), i)
		if err != nil {
			return out, fmt.Errorf("prepare step %d: %w", i+1, err)
		}
		if len(bindings) == 0 {
			out.Steps[i].State = Satisfied
			continue
		}
		if err := ctx.Err(); err != nil {
			return out, err
		}
		attempted, sendErr := e.SetOnce(ctx, bindings, doc.requiredReads(i, len(final), targetReads))
		if !attempted {
			if sendErr == nil {
				sendErr = ErrConflict
			}
			return out, fmt.Errorf("before step %d: %w", i+1, sendErr)
		}
		out.Final, out.NeedsReconciliation = Uncertain, true
		checks, readErr := doc.readback(ctx, e.Fresh(), i+1, slices.Concat(step, doc.mediaGuard(i)))
		out.Steps[i] = Step{State: Verified, Attempted: true, Readback: checks}
		if readErr != nil {
			out.Steps[i].State = Uncertain
		}
		if len(final) == 0 {
			out.complete(cloneChecks(checks), readErr)
		}
		if err := errors.Join(sendErr, readErr); err != nil {
			return out, fmt.Errorf("apply step %d: %w", i+1, err)
		}
	}
	if len(final) == 0 {
		return out, nil
	}
	checks, err := doc.readback(ctx, e.Fresh(), len(doc.Steps), final)
	out.complete(checks, err)
	return out, err
}

func (r *Result) complete(checks []Readback, err error) {
	r.Readback = checks
	r.Final = Verified
	r.NeedsReconciliation = err != nil
	if err != nil {
		r.Final = Uncertain
	}
}

// Keep the final snapshot and step history independently editable.
func cloneChecks(checks []Readback) []Readback {
	out := slices.Clone(checks)
	for i, v := range out {
		out[i].Expected = v.Expected.Clone()
		out[i].Actual = v.Actual.Clone()
	}
	return out
}

// Budget the rest of the ordinary path, including subsequent preparations,
// SETs and all phase and final reads. A satisfied step can save requests.
// Pagination and retries can still use more than this minimum.
func (d Document) requiredReads(i, final, target int) int {
	cost := func(completed int) int {
		n := target
		if d.Resolution != nil {
			for _, f := range d.Resolution.Fields {
				if d.guard(f, i) && !d.guard(f, completed) {
					n--
				}
			}
		}
		return n
	}
	minimum := final
	if final > 0 {
		minimum += cost(len(d.Steps))
	}
	for n := i; n < len(d.Steps); n++ {
		if n > i {
			minimum += len(d.Steps[n]) + cost(n) + len(d.preGuard(n)) + 1
		}
		minimum += len(d.Steps[n]) + cost(n+1) + len(d.mediaGuard(n))
	}
	return minimum
}

// Verify reconciles final values with current observations without SET.
func Verify(ctx context.Context, r model.Reader, plan Plan) (Result, error) {
	out := Result{Digest: plan.Digest(), Final: Uncertain, NeedsReconciliation: true}
	if err := plan.doc.validateHeader(); err != nil {
		return out, errors.Join(ErrUnverified, err)
	}
	id, err := Identity(ctx, r)
	if err != nil {
		return out, errors.Join(ErrUnverified, err)
	}
	if id != plan.ObjectID() {
		return out, errors.Join(ErrUnverified, ErrConflict)
	}
	checks, err := plan.doc.readback(ctx, r, len(plan.doc.Steps), plan.doc.Final())
	out.complete(checks, err)
	return out, err
}
