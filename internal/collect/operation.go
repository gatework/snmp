package collect

import (
	"context"
	"strings"
	"sync"
	"time"

	"github.com/gatework/snmp/internal/model"
	"github.com/gatework/snmp/internal/replay"
)

// Policy selects columns requiring GETNEXT. A nil policy allows normal walks.
type Policy func(root model.OID) bool

type nextWalker interface {
	WalkNext(ctx context.Context, root model.OID, yield func(model.Index, model.Value) error) (model.Observation, error)
}

// Operation is a bounded, read-only observation. It pins the source, budget,
// traversal policy and sample clock. Callers pass cancellation separately.
type Operation struct {
	session  *Session
	borrowed *Operation
	source   model.Reader
	policy   Policy
	at       time.Time

	mu      sync.Mutex
	values  map[model.OID]model.Value
	bytes   int
	columns *columns
}

// Begin starts an independent observation, inheriting any active wire budget.
func (s *Session) Begin(ctx context.Context, policy Policy) *Operation {
	source := s.source
	if binder, ok := source.(interface {
		BindRead(ctx context.Context) model.Reader
	}); ok {
		source = binder.BindRead(ctx)
	}
	op := &Operation{session: s, source: source, policy: policy}
	if inner, ok := source.(*Operation); ok {
		// One cache per operation. A borrowed view still contributes its
		// lifetime and traversal restrictions, even on cache hits.
		op.source, op.borrowed, op.at = inner.source, inner, inner.at
	} else if at, ok := ctx.Value(collectionTimeKey{}).(time.Time); ok && !s.Offline() {
		op.at = at
	} else {
		op.at = s.SnapshotTime()
	}
	return op
}

// Fresh discards cached values and columns without resetting the budget,
// clock or traversal policy, including when the source is a borrowed view.
func (o *Operation) Fresh() *Operation {
	next := &Operation{session: o.session, borrowed: o.borrowed, source: o.source, policy: o.policy, at: o.at}
	if o.columnCache() != nil {
		next.ShareColumns()
	}
	return next
}

// Offline reports whether this operation is confined to recordings.
func (o *Operation) Offline() bool { return o.session.Offline() }

// SnapshotTime returns the operation's start or recorded observation time.
func (o *Operation) SnapshotTime() time.Time { return o.at }

// Bind keeps the same observation when a projection needs a restart.
func (o *Operation) Bind(ctx context.Context) (context.Context, *Operation) { return ctx, o }

// Read caches only successful scalars and isolates mutable octets.
func (o *Operation) Read(ctx context.Context, oid model.OID) (model.Value, error) {
	var v model.Value
	err := o.use(ctx, func() error {
		o.mu.Lock()
		cached, ok := o.values[oid]
		o.mu.Unlock()
		if ok {
			v = cached.Clone()
			return nil
		}
		var err error
		v, err = o.source.Read(ctx, oid)
		if err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		o.store(oid, v)
		return nil
	})
	return v, err
}

// CanRestart requires an initial bulk walk and a shared wire budget. Pure
// replay and third-party one-pass readers do not opt into retries.
func (o *Operation) CanRestart(root model.OID) bool {
	if o.nextOnly(root) {
		return false
	}
	if src, ok := o.source.(interface{ CanRestart(root model.OID) bool }); ok {
		return src.CanRestart(root)
	}
	_, ok := o.source.(interface {
		nextWalker
		budgeter
	})
	return ok
}

// Walk uses the pinned traversal mode for the selected column.
func (o *Operation) Walk(ctx context.Context, root model.OID, yield func(model.Index, model.Value) error) (model.Observation, error) {
	return o.walk(ctx, root, yield, o.nextOnly(root))
}

// WalkNext traverses a column without substituting GETBULK.
func (o *Operation) WalkNext(ctx context.Context, root model.OID, yield func(model.Index, model.Value) error) (model.Observation, error) {
	return o.walk(ctx, root, yield, true)
}

func (o *Operation) walk(ctx context.Context, root model.OID, yield func(model.Index, model.Value) error, next bool) (model.Observation, error) {
	var obs model.Observation
	err := o.use(ctx, func() error {
		if yield == nil {
			return model.ErrMalformed
		}
		walk := o.source.Walk
		if next {
			switch r := o.source.(type) {
			case nextWalker:
				walk = r.WalkNext
			case *replay.Replay:
			default:
				obs.Completion = model.Unsupported
				return model.ErrUnsupported
			}
		}
		var err error
		if cache := o.columnCache(); cache != nil {
			obs, err = cache.walk(ctx, columnKey{root, next}, walk, yield)
		} else {
			obs, err = walk(ctx, root, yield)
		}
		if err == nil && ctx.Err() != nil {
			obs.Completion = model.Partial
			return ctx.Err()
		}
		return err
	})
	return obs, err
}

func (o *Operation) use(ctx context.Context, fn func() error) error {
	if o.borrowed == nil {
		return o.session.Use(ctx, fn)
	}
	return o.session.Use(ctx, func() error { return o.borrowed.use(ctx, fn) })
}

func (o *Operation) store(oid model.OID, v model.Value) {
	o.mu.Lock()
	defer o.mu.Unlock()
	size := len(oid) + len(v.Bytes) + len(v.OID)
	if _, ok := o.values[oid]; ok || len(o.values) >= 1024 || o.bytes+size > 1<<20 {
		return
	}
	if o.values == nil {
		o.values = make(map[model.OID]model.Value)
	}
	o.values[oid] = v.Clone()
	o.bytes += size
}

func (o *Operation) nextOnly(root model.OID) bool {
	// A restricted column stays restricted for walks pushed down to an
	// INDEX prefix, including walks made through borrowing views.
	if o.policy != nil {
		if name, err := model.ParseOID(string(root)); err == nil {
			for {
				if o.policy(name) {
					return true
				}
				dot := strings.LastIndexByte(string(name), '.')
				if dot < 0 {
					break
				}
				name = name[:dot]
			}
		}
	}
	return o.borrowed != nil && o.borrowed.nextOnly(root)
}
