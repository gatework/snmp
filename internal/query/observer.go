package query

import (
	"context"

	"github.com/gatework/snmp/internal/model"
)

// Source is a completed evaluation of one leaf, independent of wire retries.
type Source struct {
	Selection
	Symbol         model.Symbol
	Completion     model.Completion
	Rows           int
	NoSuchInstance bool
	Err            error
}

// Observer follows a single synchronous projection. It is never attached
// to the client or the shared operation cache.
type Observer interface {
	Observed(src Source)
	FellBack(symbol model.Symbol, completion model.Completion)
}

type observerKey struct{}

// WithObserver enables source reporting for the duration of one algorithm.
func WithObserver(ctx context.Context, observer Observer) context.Context {
	return context.WithValue(ctx, observerKey{}, observer)
}

// ObserverFrom returns nil outside a traced algorithm.
func ObserverFrom(ctx context.Context) Observer {
	observer, _ := ctx.Value(observerKey{}).(Observer)
	return observer
}
