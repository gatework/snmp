package snmp_test

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/gatework/snmp"
)

func recorded(t *testing.T, name string) *snmp.Replay {
	t.Helper()
	rows := []snmp.VarBind{
		{OID: "1.3.6.1.2.1.1.1.0", Value: octets("Fixture")},
		{OID: "1.3.6.1.2.1.1.2.0", Value: snmp.Value{Kind: snmp.ObjectID, OID: "1.3.6.1.4.1.25461.999"}},
		{OID: "1.3.6.1.2.1.1.3.0", Value: snmp.Value{Kind: snmp.Unsigned, Uint: 1}},
		{OID: "1.3.6.1.2.1.1.5.0", Value: octets(name)},
		{OID: "1.3.6.1.2.1.1.7.0", Value: integer(6)},
		{OID: "1.3.6.1.2.1.31.1.1.1.1.42", Value: octets("eth42")},
		{OID: "1.3.6.1.2.1.31.1.2.1.3.7.2", Value: integer(1)},
		{OID: "1.3.6.1.2.1.31.1.2.1.3.71.3", Value: integer(2)},
	}
	r, err := snmp.NewReplay(rows, map[snmp.OID]snmp.Completion{"1.3.6.1.2.1.31.1.2.1.3": snmp.Complete}, time.Unix(741, 0))
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func octets(s string) snmp.Value { return snmp.Value{Kind: snmp.Octets, Bytes: []byte(s)} }
func integer(n int64) snmp.Value { return snmp.Value{Kind: snmp.Integer, Int: n} }

func openClient(t *testing.T, r snmp.Reader, opts ...snmp.Option) *snmp.Client {
	t.Helper()
	c, err := snmp.New(r, opts...)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if e := c.Close(); e != nil {
			t.Error(e)
		}
	})
	return c
}

func TestPinnedDevice(t *testing.T) {
	c := openClient(t, recorded(t, "demo"))
	first := c.Device()
	if first.Profile().Driver != "standard" {
		t.Fatal(first.Profile())
	}
	ctx := t.Context()
	next, err := c.Discover(ctx)
	if err != nil || next != c.Device() || next.Profile().Driver != "layer3.paloalto" || first.Profile().Driver != "standard" {
		t.Fatal(err, next.Profile())
	}
	if _, err = first.Changes().Plan(ctx, snmp.SetName("other")); !errors.Is(err, snmp.ErrChangeConflict) {
		t.Fatal(err)
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err = c.Discover(canceled); !errors.Is(err, context.Canceled) || c.Device().Profile().Driver != "standard" || next.Profile().Driver != "layer3.paloalto" {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for range 50 {
				v := c.Device()
				if v.Capabilities().DriverID != v.Profile().Driver {
					t.Error(v.Profile())
				}
				if first.Profile().Driver != "standard" || next.Profile().Driver != "layer3.paloalto" {
					t.Error("published view mutated")
				}
			}
		})
	}
	for range 20 {
		if _, err = c.Discover(ctx); err != nil {
			t.Fatal(err)
		}
		_, _ = c.Discover(canceled)
	}
	wg.Wait()
	if err = c.Close(); err != nil {
		t.Fatal(err)
	}
	for _, d := range []*snmp.Device{first, next, c.Device()} {
		if _, err = d.System(ctx); !errors.Is(err, snmp.ErrClosed) {
			t.Fatal(err)
		}
	}
}

func TestReplayScopes(t *testing.T) {
	ctx := t.Context()
	blue := snmp.Scope{Kind: snmp.VRFScope, Name: "blue"}
	src := recorded(t, "default")
	scopes := map[snmp.Scope]*snmp.Replay{blue: recorded(t, "blue")}
	c := openClient(t, src, snmp.WithReplayScopes(scopes))
	clear(scopes)
	d, err := c.Discover(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var saved *snmp.Device
	err = d.Routing().VRF("blue").InContext(ctx, func(view *snmp.Device) error {
		saved = view
		if view.Scope() != blue || view.Profile() != d.Profile() {
			return fmt.Errorf("unexpected scoped view %v", view.Profile())
		}
		x, e := view.System(ctx)
		if e != nil {
			return e
		}
		if x.Data.Name.Value != "blue" {
			return fmt.Errorf("scoped name %v", x)
		}
		if e = view.InScope(ctx, blue, func(*snmp.Device) error { return nil }); !errors.Is(e, snmp.ErrUnsupported) {
			t.Fatal(e)
		}
		if _, e = view.Changes().Plan(ctx, snmp.SetName("x")); !errors.Is(e, snmp.ErrUnsupported) {
			t.Fatal(e)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = saved.System(ctx); !errors.Is(err, snmp.ErrClosed) {
		t.Fatal(err)
	}
	if err = d.InScope(ctx, snmp.Scope{Kind: snmp.VLANScope, Name: "78"}, func(*snmp.Device) error { return nil }); !errors.Is(err, snmp.ErrOfflineMiss) {
		t.Fatal(err)
	}
	if _, err = snmp.New(src, snmp.WithContextProvider(func(context.Context, snmp.ContextSpec, func(snmp.ScopeBinding) error) error { return nil })); !errors.Is(err, snmp.ErrMalformed) {
		t.Fatal(err)
	}
}

type borrowed struct{ snmp.Reader }

func TestCloseRevokesScopedReads(t *testing.T) {
	ctx := t.Context()
	src := borrowed{recorded(t, "other")}
	c := openClient(t, src, snmp.WithContextProvider(func(_ context.Context, s snmp.ContextSpec, use func(snmp.ScopeBinding) error) error {
		_ = use(snmp.ScopeBinding{Reader: src, Version: snmp.Version3, ProtocolContext: s.Scope.Name})
		return nil
	}))
	err := c.Device().InScope(ctx, snmp.Scope{Kind: snmp.VLANScope, Name: "10"}, func(view *snmp.Device) error {
		if e := c.Close(); e != nil {
			t.Fatal(e)
		}
		_, e := view.Reader().Read(ctx, "1.3.6.1.2.1.1.5.0")
		return e
	})
	if !errors.Is(err, snmp.ErrClosed) {
		t.Fatal(err)
	}
}
