// Package collect isolates per-operation observations from connection lifetime.
package collect

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/gatework/snmp/internal/model"
	"github.com/gatework/snmp/internal/replay"
)

// ErrClosed signals use of a client after Close.
var ErrClosed = errors.New("snmp: client closed")

// Session guards a reader while Close waits for outstanding I/O.
type Session struct {
	parent   *Session
	source   model.Reader
	mu       sync.Mutex
	once     sync.Once
	active   sync.WaitGroup
	closed   bool
	closeErr error
}

// New wraps a borrowed reader. No I/O occurs here.
func New(source model.Reader) *Session { return &Session{source: source} }

// Borrow wraps a scoped source whose lifetime is bounded by this session.
func (s *Session) Borrow(source model.Reader) *Session { return &Session{source: source, parent: s} }

// Close retires the view, closing an owned transport exactly once.
func (s *Session) Close(fn func() error) error {
	s.once.Do(func() {
		s.mu.Lock()
		s.closed = true
		s.mu.Unlock()
		s.active.Wait()
		if fn != nil {
			s.closeErr = fn()
		}
	})
	return s.closeErr
}

// Use registers one operation without holding the session mutex in callbacks.
func (s *Session) Use(ctx context.Context, fn func() error) error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return ErrClosed
	}
	s.active.Add(1)
	s.mu.Unlock()
	defer s.active.Done()
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.parent != nil {
		return s.parent.Use(ctx, fn)
	}
	return fn()
}

// Offline recognizes immutable recordings through read-only adapters.
func (s *Session) Offline() bool {
	if _, ok := s.source.(*replay.Replay); ok {
		return true
	}
	r, ok := s.source.(interface{ Offline() bool })
	return ok && r.Offline()
}

// SnapshotTime returns the timestamp for a replay or the live collection start.
func (s *Session) SnapshotTime() time.Time {
	if r, ok := s.source.(interface{ SnapshotTime() time.Time }); ok {
		return r.SnapshotTime()
	}
	return time.Now().UTC()
}

// A session can participate in several projections of the same operation.
// This private key is the bridge for projections that accept a Reader and
// a context separately. New projections can take an Operation directly.
type operationKey struct{ session *Session }

type budgeter interface {
	WithBudget(ctx context.Context) context.Context
}

// Budget shares wire limits between independent snapshots, including SET
// preparation and verification. It never shares samples.
func (s *Session) Budget(ctx context.Context) context.Context {
	if source, ok := s.source.(budgeter); ok {
		return source.WithBudget(ctx)
	}
	return ctx
}

// CollectionLimits preserves wire ceilings across read-only session adapters.
func (s *Session) CollectionLimits() (requests int, bytes int64) {
	if src, ok := s.source.(interface{ CollectionLimits() (int, int64) }); ok {
		return src.CollectionLimits()
	}
	return 0, 0
}

type collectionTimeKey struct{}

// Collection pins one start time for live views. Replay timestamps are
// evidence from their individual recordings and must not be overwritten.
func (s *Session) Collection(ctx context.Context) context.Context {
	if ctx.Value(collectionTimeKey{}) != nil {
		return ctx
	}
	return context.WithValue(ctx, collectionTimeKey{}, s.SnapshotTime())
}

// Independent drops inherited samples, preserving the enclosing budget. Each
// subsequent operation started from this context has its own snapshot.
func (s *Session) Independent(ctx context.Context) context.Context {
	if s.current(ctx) == nil {
		return ctx
	}
	return context.WithValue(ctx, operationKey{s}, struct{}{})
}

// Operation joins an observation or starts one using default traversal.
func (s *Session) Operation(ctx context.Context) context.Context {
	return s.WithPolicy(ctx, nil)
}

// WithPolicy pins a traversal policy for all projections in this operation.
func (s *Session) WithPolicy(ctx context.Context, policy Policy) context.Context {
	if s.current(ctx) != nil {
		return ctx
	}
	ctx = s.Budget(ctx)
	return context.WithValue(ctx, operationKey{s}, s.Begin(ctx, policy))
}

// Bind returns the current operation to use for an entire traversal,
// including a possible restart in GETNEXT mode.
func (s *Session) Bind(ctx context.Context) (context.Context, *Operation) {
	if op := s.current(ctx); op != nil {
		return ctx, op
	}
	ctx = s.Operation(ctx)
	return ctx, s.current(ctx)
}

// Read obtains a scalar using the current operation, when present.
func (s *Session) Read(ctx context.Context, oid model.OID) (model.Value, error) {
	ctx, op := s.Bind(ctx)
	return op.Read(ctx, oid)
}

// Walk traverses a column using the current operation's policy.
func (s *Session) Walk(ctx context.Context, root model.OID, yield func(model.Index, model.Value) error) (model.Observation, error) {
	ctx, op := s.Bind(ctx)
	return op.Walk(ctx, root, yield)
}

func (s *Session) current(ctx context.Context) *Operation {
	op, _ := ctx.Value(operationKey{s}).(*Operation)
	return op
}
