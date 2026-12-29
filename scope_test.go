package snmp_test

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"github.com/gatework/snmp"
)

func TestScopeProviderRecoversPanic(t *testing.T) {
	// A provider can have its own recovery boundary. If the callback unwinds,
	// the view must still expire and the outer call must not wait forever.
	synctest.Test(t, func(t *testing.T) {
		src := borrowed{recorded(t, "lab")}
		recovered := errors.New("provider recovered callback panic")
		provider := func(_ context.Context, s snmp.ContextSpec, use func(snmp.ScopeBinding) error) (err error) {
			defer func() {
				if recover() != nil {
					err = recovered
				}
			}()
			return use(snmp.ScopeBinding{Reader: src, Version: snmp.Version3, ProtocolContext: s.Scope.Name})
		}
		c := openClient(t, src, snmp.WithContextProvider(provider))
		var saved *snmp.Device
		err := c.Device().InScope(t.Context(), snmp.Scope{Kind: snmp.VRFScope, Name: "blue"}, func(d *snmp.Device) error {
			saved = d
			panic("interrupted")
		})
		if !errors.Is(err, recovered) || saved == nil {
			t.Fatal(err)
		}
		if _, err := saved.System(t.Context()); !errors.Is(err, snmp.ErrClosed) {
			t.Fatal(err)
		}
	})
}

func TestScopeIdentifiers(t *testing.T) {
	src := borrowed{recorded(t, "lab")}
	provider := func(context.Context, snmp.ContextSpec, func(snmp.ScopeBinding) error) error {
		t.Fatal("invalid scope reached the provider")
		return nil
	}
	c := openClient(t, src, snmp.WithContextProvider(provider))
	for _, name := range []string{"blue\tred", "blue\x7fred", "blue\xff", "blue\u0085red"} {
		if _, err := snmp.New(src, snmp.WithDeviceID(name)); !errors.Is(err, snmp.ErrMalformed) {
			t.Errorf("device ID %q accepted", name)
		}
		s := snmp.Scope{Kind: snmp.VRFScope, Name: name}
		if err := c.Device().InScope(t.Context(), s, func(*snmp.Device) error { return nil }); !errors.Is(err, snmp.ErrMalformed) {
			t.Errorf("scope %q accepted", name)
		}
	}
}

func TestBorrowedReplayConfinement(t *testing.T) {
	t.Parallel()
	base := openClient(t, recorded(t, "lab"))
	provider := func(context.Context, snmp.ContextSpec, func(snmp.ScopeBinding) error) error {
		t.Fatal("offline readers cannot acquire a live provider")
		return nil
	}
	if _, err := snmp.New(base.Reader(), snmp.WithContextProvider(provider)); !errors.Is(err, snmp.ErrMalformed) {
		t.Fatal(err)
	}
	scopes := map[snmp.Scope]*snmp.Replay{
		{Kind: snmp.VLANScope, Name: "42"}: recorded(t, "vlan"),
		{Kind: snmp.VRFScope, Name: "42"}:  recorded(t, "vrf"),
	}
	c := openClient(t, base.Reader(), snmp.WithReplayScopes(scopes))
	for s := range scopes {
		err := c.Device().InScope(t.Context(), s, func(d *snmp.Device) error {
			got, err := d.System(t.Context())
			if err != nil {
				return err
			}
			if d.Scope() != s || d.ProtocolContext() != s.Name || got.ObservedAt.Unix() != 741 ||
				got.Data.Name.Value != string(s.Kind) {
				t.Fatal(d.Scope(), d.ProtocolContext(), got)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}

func nexusScopes(t *testing.T) (*snmp.Replay, *snmp.Replay) {
	t.Helper()
	column := func(symbol snmp.Symbol) snmp.OID {
		root, err := snmp.DefaultCatalog().Resolve(symbol)
		if err != nil {
			t.Fatal(err)
		}
		return root
	}
	mapping := column("CISCO-CONTEXT-MAPPING-MIB::cContextMappingVrfName")
	base, err := snmp.NewReplay([]snmp.VarBind{
		{OID: "1.3.6.1.2.1.1.1.0", Value: octets("Cisco NX-OS test")},
		{OID: "1.3.6.1.2.1.1.2.0", Value: snmp.Value{Kind: snmp.ObjectID, OID: "1.3.6.1.4.1.9.1.1"}},
		{OID: "1.3.6.1.2.1.1.3.0", Value: snmp.Value{Kind: snmp.Unsigned, Uint: 10}},
		{OID: "1.3.6.1.2.1.1.5.0", Value: octets("lab")},
		{OID: "1.3.6.1.2.1.1.7.0", Value: integer(6)},
		{OID: mapping + ".3.114.101.100", Value: octets("blue")},
	}, map[snmp.OID]snmp.Completion{mapping: snmp.Complete}, time.Unix(41, 0))
	if err != nil {
		t.Fatal(err)
	}
	// The VRF reader cannot access the default context's mapping column.
	index := column("IP-MIB::ipAddressIfIndex")
	typ := column("IP-MIB::ipAddressType")
	prefix := column("IP-MIB::ipAddressPrefix")
	scoped, err := snmp.NewReplay([]snmp.VarBind{
		{OID: index + ".1.4.192.0.2.2", Value: integer(4)},
		{OID: typ + ".1.4.192.0.2.2", Value: integer(1)},
	}, map[snmp.OID]snmp.Completion{index: snmp.Complete, typ: snmp.Complete, prefix: snmp.Complete, column("IP-MIB::ipAdEntIfIndex"): snmp.Complete}, time.Unix(42, 0))
	if err != nil {
		t.Fatal(err)
	}
	return base, scoped
}

func TestVRFScopeBinding(t *testing.T) {
	base, child := nexusScopes(t)
	blue := snmp.Scope{Kind: snmp.VRFScope, Name: "blue"}
	c := openClient(t, base, snmp.WithReplayScopes(map[snmp.Scope]*snmp.Replay{blue: child}))
	ctx := t.Context()
	d, err := c.Discover(ctx)
	if err != nil || d.Profile().Driver != "layer3.nexus" {
		t.Fatal(err, d.Profile())
	}
	check := func(view *snmp.Device) error {
		r := view.Routing()
		vrf := r.VRF("blue")
		if vrf.Key() != (snmp.VRFKey{Scope: blue, Name: "blue", ProtocolContext: "red"}) {
			t.Errorf("alias lost: %+v", vrf.Key())
		}
		rows, e := vrf.Addresses(ctx)
		if e != nil || len(rows.Data) != 1 || rows.Data[0].Scope != "red" {
			t.Errorf("incorrect ownership: %+v, %v", rows, e)
		}
		if other, e := r.VRF("red").Addresses(ctx); !errors.Is(e, snmp.ErrUnsupported) || len(other.Data) != 0 {
			t.Errorf("incorrect alias VRF: %+v, %v", other, e)
		}
		ports, e := r.Interfaces(ctx)
		if e != nil || ports.Data[4] != "blue" {
			t.Errorf("incorrect ports: %+v, %v", ports, e)
		}
		return nil
	}
	if err = d.InScope(ctx, blue, check); err != nil {
		t.Fatal(err)
	}
	if err = d.Routing().VRF("blue").InContext(ctx, check); err != nil {
		t.Fatal(err)
	}
}

func TestExplicitScopeBinding(t *testing.T) {
	t.Parallel()
	base, child := nexusScopes(t)
	blue := snmp.Scope{Kind: snmp.VRFScope, Name: "blue"}
	for _, tc := range []struct {
		name      string
		version   snmp.Version
		contextID string
		want      error
	}{
		{"explicit v2c ID", snmp.Version2c, "asset-42-blue", nil},
		{"mapped v3", snmp.Version3, "red", nil},
		{"conflicting v3", snmp.Version3, "other", snmp.ErrMalformed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			b := snmp.ScopeBinding{Reader: child, Version: tc.version, ProtocolContext: tc.contextID}
			bindings := map[snmp.Scope]snmp.ScopeBinding{blue: b}
			option := snmp.WithReplayBindings(bindings)
			clear(bindings)
			c := openClient(t, base, option)
			ctx := t.Context()
			d, err := c.Discover(ctx)
			if err != nil {
				t.Fatal(err)
			}
			called := false
			err = d.InScope(ctx, blue, func(view *snmp.Device) error {
				called = true
				rows, e := view.Routing().VRF("blue").Addresses(ctx)
				if e != nil || len(rows.Data) != 1 || rows.Data[0].Scope != tc.contextID {
					t.Errorf("scope: %+v, %v", rows, e)
				}
				return e
			})
			if !errors.Is(err, tc.want) || called != (tc.want == nil) {
				t.Fatal(err, called)
			}
		})
	}
	for _, binding := range []snmp.ScopeBinding{
		{Reader: borrowed{child}, Version: snmp.Version2c, ProtocolContext: "blue"},
		{Reader: child, Version: snmp.Version3},
		{Reader: child, Version: snmp.Version("4"), ProtocolContext: "blue"},
	} {
		if _, err := snmp.New(base, snmp.WithReplayBindings(map[snmp.Scope]snmp.ScopeBinding{blue: binding})); !errors.Is(err, snmp.ErrMalformed) {
			t.Fatalf("invalid replay binding: %v", err)
		}
	}
}

func TestProviderMustUseAuthorizedBinding(t *testing.T) {
	base, child := nexusScopes(t)
	blue := snmp.Scope{Kind: snmp.VRFScope, Name: "blue"}
	calls := 0
	var borrow func(snmp.ScopeBinding) error
	provider := func(_ context.Context, spec snmp.ContextSpec, use func(snmp.ScopeBinding) error) error {
		calls++
		if spec.Scope != blue || spec.V3 != "red" || spec.V2Template != "%s@red" {
			t.Fatal(spec)
		}
		borrow = use
		// A provider cannot suppress a conflicting binding and retry.
		_ = use(snmp.ScopeBinding{Reader: child, Version: snmp.Version3, ProtocolContext: "other"})
		_ = use(snmp.ScopeBinding{Reader: child, Version: snmp.Version3, ProtocolContext: "red"})
		return nil
	}
	c := openClient(t, borrowed{base}, snmp.WithContextProvider(provider))
	d, err := c.Discover(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	use := func(*snmp.Device) error { t.Fatal("unapproved binding reached caller"); return nil }
	if err = d.InScope(t.Context(), blue, use); !errors.Is(err, snmp.ErrMalformed) || calls != 1 {
		t.Fatal(err, calls)
	}
	if err = borrow(snmp.ScopeBinding{}); !errors.Is(err, snmp.ErrMalformed) {
		t.Fatal(err)
	}
	if err = d.Routing().VRF("red").InContext(t.Context(), use); !errors.Is(err, snmp.ErrMissing) || calls != 1 {
		t.Fatal(err, calls)
	}
}
