package driver

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/gatework/snmp/internal/query"
)

// A partial GETNEXT traversal cannot benefit from falling back to GETNEXT.
type nextOnlyFixture struct{ restartReader }

func (r *nextOnlyFixture) WalkNext(_ context.Context, _ OID, yield func(Index, Value) error) (Observation, error) {
	r.attempts++
	if err := yield("1", capUint(1)); err != nil {
		return Observation{}, err
	}
	return Observation{Completion: Partial}, ErrTransport
}

func TestNextOnlyDoesNotRestart(t *testing.T) {
	for _, tc := range []struct {
		name string
		root OID
	}{
		{"profile", "1.3.6.1.2.1.2.2.1.1"},
		{"overlay", "1.3.6.1.4.1.9.9.820.1.1.2.1.4"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := new(nextOnlyFixture)
			c, err := New(r)
			if err != nil {
				t.Fatal(err)
			}
			reg, err := NewRegistry(Object{Symbol: "test", OID: tc.root})
			if err != nil {
				t.Fatal(err)
			}
			if tc.name == "profile" {
				c.profile.Store(&Profile{Driver: "layer2.c1900"})
			}
			col, err := query.ReadColumn(t.Context(), c.Reader(), reg, query.Column[uint32]{Symbol: "test", Decode: unsigned32})
			if !errors.Is(err, ErrTransport) || col.Completion != Partial || col.Data["1"].Value != 1 || r.attempts != 1 {
				t.Fatalf("attempts=%d, result=%+v, err=%v", r.attempts, col, err)
			}
		})
	}
}

func TestWalkDecoderFailureNeverRetries(t *testing.T) {
	r := &restartReader{failure: ErrTransport}
	c, err := New(r)
	if err != nil {
		t.Fatal(err)
	}
	spec := query.Column[uint32]{Symbol: "IF-MIB::ifIndex", Decode: func(v Value) (uint32, error) {
		if v.Int == 1 {
			return 0, ErrMissing
		}
		return unsigned32(v)
	}}
	col, err := query.ReadColumn(t.Context(), c.Reader(), standard, spec)
	if !errors.Is(err, ErrMissing) || !errors.Is(err, ErrTransport) || col.Data["1"].State != Invalid || r.attempts != 1 {
		t.Fatalf("lost decode error, attempts=%d, result=%+v, err=%v", r.attempts, col, err)
	}
}

func TestCancelAtLastRow(t *testing.T) {
	const root OID = "1.3.6"
	r, err := NewReplay([]VarBind{{OID: root + ".1", Value: capUint(3)}}, map[OID]Completion{root: Complete}, time.Unix(7, 0))
	if err != nil {
		t.Fatal(err)
	}
	c, err := New(r)
	if err != nil {
		t.Fatal(err)
	}
	ctx := c.Observation(t.Context())
	if _, err = c.Reader().Walk(ctx, root, func(Index, Value) error { return nil }); err != nil {
		t.Fatal(err)
	}
	for _, reader := range []Reader{r, c.Reader()} {
		child, cancel := context.WithCancel(ctx)
		obs, issue := reader.Walk(child, root, func(Index, Value) error { cancel(); return nil })
		cancel()
		if !errors.Is(issue, context.Canceled) || obs.Completion != Partial {
			t.Errorf("%T returned %v, %v", reader, obs, issue)
		}
	}
}

func TestScopedTraversal(t *testing.T) {
	for _, scenario := range []string{"parent", "provider", "bulk"} {
		t.Run(scenario, func(t *testing.T) {
			r := &restartReader{failure: ErrTransport}
			provider, err := New(r)
			if err != nil {
				t.Fatal(err)
			}
			defer provider.Close()
			parent, err := New(r)
			if err != nil {
				t.Fatal(err)
			}
			defer parent.Close()
			restricted := &Profile{Driver: "layer2.c1900"}
			want := 1
			switch scenario {
			case "parent":
				parent.profile.Store(restricted)
			case "provider":
				provider.profile.Store(restricted)
			default:
				want = 2
			}
			scoped, err := parent.Scoped(provider.Reader(), Version2c, "blue", "blue")
			if err != nil {
				t.Fatal(err)
			}
			defer scoped.Close()
			spec := query.Column[uint32]{Symbol: "IF-MIB::ifIndex", Decode: unsigned32}
			ctx := scoped.Observation(t.Context())
			col, err := query.ReadColumn(ctx, scoped.Reader(), standard, spec)
			if err != nil || col.Completion != Complete || col.Data["2"].Value != 2 ||
				r.attempts != want || r.budgets != 1 {
				t.Fatal(col, err, r.attempts, r.budgets)
			}
			if err := provider.Close(); err != nil {
				t.Fatal(err)
			}
			if _, err := query.ReadColumn(ctx, scoped.Reader(), standard, spec); !errors.Is(err, ErrClosed) {
				t.Fatal("cached scoped view outlived its provider", err)
			}
		})
	}
}
