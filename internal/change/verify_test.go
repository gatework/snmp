package change

import (
	"errors"
	"testing"

	"github.com/gatework/snmp/internal/model"
)

func TestPrepareSatisfiedRequiresMatchingWireType(t *testing.T) {
	f := newFixture("layer3.arista")
	const oid model.OID = "1.3.6.1.2.1.17.7.1.4.5.1.1.3"
	step := []Assignment{{OID: oid, Before: unsigned(8), Set: unsigned(9), After: unsigned(9)}}
	f.values[oid] = model.Value{Kind: model.Unsigned, BERType: 0x41, Uint: 9}
	if b, err := Prepare(t.Context(), f, step, true); !errors.Is(err, ErrConflict) || len(b) != 0 {
		t.Fatalf("Counter32 cannot establish an Unsigned32 PVID: %v %v", b, err)
	}
	f.values[oid] = model.Value{Kind: model.Unsigned, BERType: 0x42, Uint: 9}
	if b, err := Prepare(t.Context(), f, step, true); err != nil || len(b) != 0 {
		t.Fatal(b, err)
	}
}

func TestPlanRejectsDuplicateReadbackEffects(t *testing.T) {
	f := bridgeFixture(t, "layer2.hp")
	f.put(t, dot1qPortAcceptableFrameTypes, "8", integer(2))
	d := f.plan(t, Request{Action: PortVLAN, Interface: 42, VLAN: 100})
	if len(d.Effects) != 1 {
		t.Fatal(d.Effects)
	}
	d.Effects = append(d.Effects, d.Effects[0])
	wire, err := d.Export()
	if err != nil {
		t.Fatal(err)
	}
	if _, err = Parse(wire); !errors.Is(err, ErrInvalid) {
		t.Fatal("duplicate effect accepted", err)
	}
}
