package change

import (
	"context"
	"errors"
	"testing"

	"github.com/gatework/snmp/internal/model"
)

func TestAristaAccessRequiresMoreThanPVID(t *testing.T) {
	t.Parallel()
	f := bridgeFixture(t, "layer3.arista")
	for _, action := range []Operation{PortVLAN, PortPVID} {
		if _, err := f.build(t, Request{Action: action, Interface: 42, VLAN: 100}); !errors.Is(err, model.ErrUnsupported) {
			t.Fatalf("PVID-only change must not grant %s: %v", action, err)
		}
	}
	f.put(t, ifAlias, "42", octets([]byte("desk")))
	f.plan(t, Request{Action: PortAlias, Interface: 42, Text: "desk 2"})
}

func TestPreviousPolicyCannotBeReused(t *testing.T) {
	t.Parallel()
	f := newFixture("standard")
	f.put(t, ifAlias, "1", octets([]byte("old")))
	d := f.plan(t, Request{Action: PortAlias, Interface: 1, Text: "new"})
	for _, previous := range []string{
		"4.0-761c9ece59ba655ba56a046d1ad10ddde4e6e060ac10069963e8298f59f76c91",
		"4.1-5885103e6a406a6e3d13e9f2001f850d6809f23e6d07dfa4a2fc381d2709d4d1",
		"4.2-5885103e6a406a6e3d13e9f2001f850d6809f23e6d07dfa4a2fc381d2709d4d1",
	} {
		d.PolicyVersion = previous
		assertStalePlan(t, f, d)
	}
}

func assertStalePlan(t *testing.T, f *fixture, d Document) {
	t.Helper()
	raw, err := d.Export()
	if err != nil {
		t.Fatal(err)
	}
	if _, err = Parse(raw); !errors.Is(err, ErrInvalid) {
		t.Fatalf("old approval target imported: %v", err)
	}
	ex := Executor{Fresh: func() model.Reader { return f }, SetOnce: func(context.Context, []model.VarBind, int) (bool, error) {
		t.Fatal("stale plan reached SET")
		return false, ErrInvalid
	}}
	p := Plan{doc: d}
	if _, err = ex.Execute(t.Context(), p); err == nil {
		t.Fatal("stale plan executed")
	}
	applyFixtureStep(f, d.Steps[0])
	if got, err := Verify(t.Context(), f, p); !errors.Is(err, ErrUnverified) || !got.NeedsReconciliation {
		t.Fatal(got, err)
	}
}
