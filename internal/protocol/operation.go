package protocol

import (
	"context"

	"github.com/gatework/snmp/internal/model"
)

// BindRead creates a read-only transport for one operation. The counter is
// shared with an enclosing transaction, if any. No request context is held.
func (r *Reader) BindRead(ctx context.Context) model.Reader {
	b, _ := ctx.Value(budgetKey{r}).(*budget)
	if b == nil {
		b = r.newBudget(ctx)
	}
	return readBinding{r, b}
}

func (r *Reader) newBudget(ctx context.Context) *budget {
	shared, _ := ctx.Value(collectionKey{}).(*collectionBudget)
	return &budget{requests: r.limits.Requests, bytes: r.limits.Bytes, shared: shared}
}

type readBinding struct {
	reader *Reader
	limit  *budget
}

// ColumnLimit includes an exact prefix row when a traversal also uses GET.
func (r *Reader) ColumnLimit() int { return r.limit }

func (b readBinding) ColumnLimit() int { return b.reader.ColumnLimit() }

// WalkPageSize bounds the number of successors in a single response.
// An agent may return shorter pages or force a smaller size with tooBig.
func (b readBinding) WalkPageSize() int {
	if b.reader.v1 {
		return 1
	}
	return int(b.reader.bulk)
}

func (b readBinding) Read(ctx context.Context, oid model.OID) (model.Value, error) {
	return b.reader.Read(b.bind(ctx), oid)
}

func (b readBinding) Walk(ctx context.Context, root model.OID, yield func(model.Index, model.Value) error) (model.Observation, error) {
	return b.reader.Walk(b.bind(ctx), root, yield)
}

func (b readBinding) WalkNext(ctx context.Context, root model.OID, yield func(model.Index, model.Value) error) (model.Observation, error) {
	return b.reader.WalkNext(b.bind(ctx), root, yield)
}

func (b readBinding) CanRestart(_ model.OID) bool { return !b.reader.v1 }

func (b readBinding) bind(ctx context.Context) context.Context {
	key := budgetKey{b.reader}
	if ctx.Value(key) == b.limit {
		return ctx
	}
	return context.WithValue(ctx, key, b.limit)
}
