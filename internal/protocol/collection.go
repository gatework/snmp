package protocol

import (
	"context"
	"sync"
)

// CollectionLimits exposes only the aggregate wire ceilings. Rows are
// bounded separately for each column, by the reader which owns it.
func (r *Reader) CollectionLimits() (requests int, bytes int64) {
	return r.limits.Requests, r.limits.Bytes
}

type collectionKey struct{}

// WithCollectionBudget adds a ceiling across the managed readers of a
// single collection. Individual readers retain their own stricter limits.
// A supplied Reader cannot expose its wire activity unless it uses this
// adapter, so use the defaults for any managed children of such a reader.
func WithCollectionBudget(ctx context.Context, requests int, bytes int64) context.Context {
	if ctx.Value(collectionKey{}) != nil {
		return ctx
	}
	return NewCollectionBudget(ctx, requests, bytes)
}

// NewCollectionBudget isolates a new managed target from any enclosing
// collection. Each of its authorized children then reuses this ceiling.
func NewCollectionBudget(ctx context.Context, requests int, bytes int64) context.Context {
	if requests <= 0 {
		requests = defaultRequests
	}
	if bytes <= 0 {
		bytes = defaultBytes
	}
	return context.WithValue(ctx, collectionKey{}, &collectionBudget{requests: requests, bytes: bytes})
}

// Reader gates are independent. Hold the shared lock only while accounting
// for an actual packet, never during network I/O or user callbacks.
type collectionBudget struct {
	mu       sync.Mutex
	requests int
	bytes    int64
}

func (b *collectionBudget) remaining() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.bytes <= 0 {
		return 0
	}
	return b.requests
}

func (b *collectionBudget) take() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.requests <= 0 || b.bytes <= 0 {
		return false
	}
	b.requests--
	return true
}

func (b *collectionBudget) receive(n int) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.bytes -= int64(n)
	return b.bytes >= 0
}
