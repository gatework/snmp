package driver

import (
	"context"

	"github.com/gatework/snmp/internal/query"
)

// Observed retains the actual leaf selector, even if a business key was
// translated to a different table index or prefix before reading.
func (r MethodReader) Observed(src query.Source) {
	r.record(MethodAttempt{Symbol: src.Symbol, Exact: src.Exact, Prefix: src.Prefix,
		Completion: src.Completion, Rows: src.Rows, NoSuchInstance: src.NoSuchInstance, Err: src.Err})
}

// FellBack identifies the candidate that triggered a transition. A source
// can have intervening dependencies, so the last attempt may be unrelated.
func (r MethodReader) FellBack(sym Symbol, completion Completion) {
	if r.attempts == nil {
		return
	}
	steps := *r.attempts
	for i := len(steps) - 1; i >= 0; i-- {
		if steps[i].Symbol != sym || steps[i].Completion != completion || steps[i].Rows != 0 {
			continue
		}
		switch completion {
		case Unsupported:
			steps[i].Fallback = "unsupported"
		case Complete:
			steps[i].Fallback = "empty"
		case Partial, Unverified:
			return
		}
		return
	}
}

func traceFallback(ctx context.Context, sym Symbol, completion Completion) {
	if observer := query.ObserverFrom(ctx); observer != nil && ctx.Err() == nil {
		observer.FellBack(sym, completion)
	}
}
