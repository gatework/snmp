package collect

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"github.com/gatework/snmp/internal/model"
	"github.com/gatework/snmp/internal/replay"
)

type scopedSource struct {
	cells
	binds, reads int
}

func (s *scopedSource) BindRead(context.Context) model.Reader {
	s.binds++
	return s
}

func (s *scopedSource) Read(context.Context, model.OID) (model.Value, error) {
	s.reads++
	return model.Value{Kind: model.Octets, Bytes: []byte{byte(s.reads)}}, nil
}

func (s *scopedSource) SnapshotTime() time.Time { return time.Unix(42, 0) }

func TestOperationFresh(t *testing.T) {
	t.Parallel()
	source := new(scopedSource)
	session := New(source)
	op := session.Begin(t.Context(), nil)
	op.ShareColumns()
	const key = "1.3.6.1.2"
	for i := 1; i <= 2; i++ {
		for range 2 {
			v, err := op.Read(t.Context(), key)
			if err != nil || v.Bytes[0] != byte(i) {
				t.Fatal(v, err)
			}
			v.Bytes[0] = 99
			_, err = op.Walk(t.Context(), key, func(model.Index, model.Value) error { return nil })
			if err != nil {
				t.Fatal(err)
			}
		}
		if source.binds != 1 || source.reads != i || source.calls != i || op.SnapshotTime().Unix() != 42 {
			t.Fatal(source)
		}
		canceled, cancel := context.WithCancel(t.Context())
		cancel()
		if _, err := op.Read(canceled, key); !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
		op = op.Fresh()
	}
	if err := session.Close(nil); err != nil {
		t.Fatal(err)
	}
	if _, err := op.Read(t.Context(), key); !errors.Is(err, ErrClosed) {
		t.Fatal(err)
	}
}

func TestCloseWaitsForBorrowedWalk(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		parent := New(new(scopedSource))
		child := parent.Borrow(new(scopedSource))
		op := child.Begin(t.Context(), nil)
		started, release, done := make(chan struct{}), make(chan struct{}), make(chan error, 1)
		go func() {
			_, err := op.Walk(t.Context(), "1.3.6", func(model.Index, model.Value) error {
				close(started)
				<-release
				return nil
			})
			done <- err
		}()
		<-started
		closed := make(chan error, 1)
		go func() { closed <- parent.Close(nil) }()
		synctest.Wait()
		select {
		case <-closed:
			t.Error("closed while a scoped walk was in flight")
		default:
		}
		close(release)
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		if err := <-closed; err != nil {
			t.Fatal(err)
		}
		if _, err := op.Read(t.Context(), "1.3.6"); !errors.Is(err, ErrClosed) {
			t.Fatal(err)
		}
	})
}

func TestCollectionTimeAndScopeIsolation(t *testing.T) {
	t.Parallel()
	parent := New(new(scopedSource))
	live := parent.Borrow(new(cells))
	recording, err := replay.NewReplay(nil, nil, time.Unix(123, 0))
	if err != nil {
		t.Fatal(err)
	}
	frozen := parent.Borrow(recording)
	ctx := parent.Collection(t.Context())
	_, a := parent.Bind(ctx)
	_, b := live.Bind(ctx)
	_, c := frozen.Bind(ctx)
	if a.SnapshotTime().Unix() != 42 || b.SnapshotTime() != a.SnapshotTime() || c.SnapshotTime().Unix() != 123 {
		t.Fatal(a.SnapshotTime(), b.SnapshotTime(), c.SnapshotTime())
	}
}

type canceledSource struct{ cancel context.CancelFunc }

func (r canceledSource) Read(context.Context, model.OID) (model.Value, error) {
	r.cancel()
	return model.Value{}, model.ErrMissing
}

func (r canceledSource) Walk(context.Context, model.OID, func(model.Index, model.Value) error) (model.Observation, error) {
	r.cancel()
	return model.Observation{Completion: model.Unsupported}, model.ErrUnsupported
}

func TestCanceledSourceCannotEstablishAbsence(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	const root model.OID = "1.3.6"
	op := New(canceledSource{cancel: cancel}).Begin(ctx, nil)
	if _, err := op.Read(ctx, root); !errors.Is(err, context.Canceled) || !errors.Is(err, model.ErrMissing) || model.OnlyMissing(err) {
		t.Error(err)
	}
	for _, shared := range []bool{false, true} {
		ctx, cancel := context.WithCancel(t.Context())
		op := New(canceledSource{cancel: cancel}).Begin(ctx, nil)
		if shared {
			op.ShareColumns()
		}
		obs, err := op.Walk(ctx, root, func(model.Index, model.Value) error { return nil })
		cancel()
		if obs.Completion != model.Partial || !errors.Is(err, context.Canceled) || !errors.Is(err, model.ErrUnsupported) {
			t.Error(shared, obs, err)
		}
	}
}
