package change

import (
	"context"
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

// A view can lose access to a column after a change. Only a missing
// instance of a visible column supports the expected row transition.
type statusException struct {
	*fixture
	oid model.OID
	tag uint8
	err error
}

func (r statusException) Read(ctx context.Context, oid model.OID) (model.Value, error) {
	if oid == r.oid {
		return model.Value{Kind: model.Missing, BERType: r.tag}, r.err
	}
	return r.fixture.Read(ctx, oid)
}

func TestReadbackRequiresInstanceEvidence(t *testing.T) {
	t.Parallel()
	f := newFixture("layer2.baystack")
	f.put(t, rcVLANID, "100", integer(100))
	f.put(t, rcVLANRowStatus, "100", integer(1))
	d := f.plan(t, Request{Action: DeleteVLAN, VLAN: 100})
	for _, tc := range []struct {
		name      string
		tag       uint8
		err, want error
	}{
		{"object exception", 0x80, model.ErrMissing, model.ErrNoSuchObject},
		{"bare object exception", 0x80, nil, model.ErrNoSuchObject},
		{"invalid exception", 0x82, model.ErrMissing, model.ErrMalformed},
		{"instance exception", 0x81, model.ErrMissing, nil},
		{"missing from canceled read", 0x81, errors.Join(model.ErrMissing, context.Canceled), context.Canceled},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := statusException{f, d.Steps[0][0].OID, tc.tag, tc.err}
			out, err := Verify(t.Context(), r, Plan{doc: d})
			if tc.want == nil {
				if err != nil || out.Final != Verified || out.NeedsReconciliation {
					t.Fatal(out, err)
				}
			} else if !errors.Is(err, ErrUnverified) || !errors.Is(err, tc.want) || out.Final != Uncertain || !out.NeedsReconciliation || len(out.Readback) != 1 || out.Readback[0].Matched {
				t.Fatal(out, err)
			}
		})
	}
}

func TestCreateRequiresInstanceEvidence(t *testing.T) {
	t.Parallel()
	f := newFixture("layer2.baystack")
	create := Request{Action: CreateVLAN, VLAN: 100, Text: "blue"}
	d := f.plan(t, create)
	r := statusException{f, d.Steps[0][1].OID, 0x80, model.ErrMissing}
	if _, err := Build(t.Context(), r, Endpoint{Target: "switch:161", Scope: "ctx", DriverID: f.driver, CatalogVersion: "fixture"}, []Request{create}); !errors.Is(err, model.ErrNoSuchObject) {
		t.Errorf("accepted hidden creation target: %v", err)
	}
	if got, err := Prepare(t.Context(), r, d.Steps[0], false); !errors.Is(err, ErrConflict) || !errors.Is(err, model.ErrNoSuchObject) || len(got) != 0 {
		t.Errorf("prepared hidden creation target: %v %v", got, err)
	}
}
