package collect

import (
	"context"
	"errors"
	"testing"

	"github.com/gatework/snmp/internal/model"
)

type cells struct {
	calls int
	fail  bool
	bytes int
}

func (r *cells) Read(context.Context, model.OID) (model.Value, error) {
	return model.Value{}, model.ErrMissing
}
func (r *cells) Walk(_ context.Context, _ model.OID, yield func(model.Index, model.Value) error) (model.Observation, error) {
	r.calls++
	b := make([]byte, r.bytes+1)
	b[0] = 1
	if e := yield("7", model.Value{Kind: model.Octets, Bytes: b}); e != nil {
		return model.Observation{Completion: model.Partial}, e
	}
	if r.fail {
		return model.Observation{Completion: model.Partial}, model.ErrIncomplete
	}
	return model.Observation{Completion: model.Complete}, nil
}

func TestColumnScope(t *testing.T) {
	r := &cells{fail: true}
	session := New(r)
	ctx := session.Shared(t.Context())
	const root = "1.3.6.1.2.1.2.2.1.2"
	receive := func(_ model.Index, v model.Value) error {
		if v.Bytes[0] != 1 {
			t.Error("mutable cache escaped")
		}
		v.Bytes[0] = 3
		return nil
	}
	for range 2 {
		if _, e := session.Walk(ctx, root, receive); !errors.Is(e, model.ErrIncomplete) {
			t.Fatal(e)
		}
	}
	r.fail = false
	for range 2 {
		if _, e := session.Walk(ctx, root, receive); e != nil {
			t.Fatal(e)
		}
	}
	if r.calls != 3 {
		t.Fatal(r.calls)
	}
	if o, e := session.Walk(ctx, root, func(model.Index, model.Value) error { return model.ErrMalformed }); !errors.Is(e, model.ErrMalformed) || o.Completion != model.Partial {
		t.Fatal(o, e)
	}
	if _, e := session.Walk(ctx, root, receive); e != nil || r.calls != 3 {
		t.Fatal(r.calls, e)
	}
	if _, e := session.Walk(session.Shared(session.Independent(ctx)), root, receive); e != nil || r.calls != 4 {
		t.Fatal(r.calls, e)
	}
	if _, e := session.Borrow(r).Walk(ctx, root, receive); e != nil || r.calls != 5 {
		t.Fatal(r.calls, e)
	}
	ctx = session.Shared(t.Context())
	r.bytes = columnBudget
	for range 2 {
		if _, e := session.Walk(ctx, root, receive); e != nil {
			t.Fatal(e)
		}
	}
	if r.calls != 7 {
		t.Fatal("over-budget recording was retained")
	}
}

type ignoringReader struct{ calls int }

func (*ignoringReader) Read(context.Context, model.OID) (model.Value, error) {
	return model.Value{}, model.ErrMissing
}

func (r *ignoringReader) Walk(_ context.Context, _ model.OID, yield func(model.Index, model.Value) error) (model.Observation, error) {
	r.calls++
	_ = yield("1", model.Value{Kind: model.Unsigned, Uint: 1})
	return model.Observation{Completion: model.Complete}, nil
}

func TestSuppressedWalkInterruption(t *testing.T) {
	t.Parallel()
	src := new(ignoringReader)
	op := New(src).Begin(t.Context(), nil)
	op.ShareColumns()
	reject := func(model.Index, model.Value) error { return model.ErrMalformed }
	for range 2 {
		obs, err := op.Walk(t.Context(), "1.3.6", reject)
		if !errors.Is(err, model.ErrMalformed) || obs.Completion != model.Partial {
			t.Fatal(obs, err)
		}
	}
	if src.calls != 2 {
		t.Fatal("a failed traversal was cached")
	}
}
