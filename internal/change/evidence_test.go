package change

import (
	"errors"
	"testing"

	"github.com/gatework/snmp/internal/model"
)

func typedBridge(t *testing.T) *fixture {
	t.Helper()
	f := hpAccessFixture(t)
	f.put(t, dot1dBasePortIfIndex, "8", model.Value{Kind: model.Integer, BERType: 2, Int: 42})
	f.put(t, dot1qPortAcceptableFrameTypes, "8", model.Value{Kind: model.Integer, BERType: 2, Int: 1})
	f.put(t, dot1qVLANForbiddenEgressPorts, "100", model.Value{Kind: model.Octets, BERType: 4, Bytes: []byte{0}})
	f.put(t, dot1qPvid, "8", model.Value{Kind: model.Unsigned, BERType: 0x42, Uint: 10})
	return f
}

func TestBridgeEvidenceWireTypes(t *testing.T) {
	t.Parallel()
	q := Request{Action: PortVLAN, Interface: 42, VLAN: 100}
	for _, tc := range []struct {
		name, key, index string
		value            model.Value
	}{
		{"counter mapping", dot1dBasePortIfIndex, "8", model.Value{Kind: model.Unsigned, BERType: 0x41, Uint: 42}},
		{"gauge mapping", dot1dBasePortIfIndex, "8", model.Value{Kind: model.Unsigned, BERType: 0x42, Uint: 42}},
		{"counter prerequisite", dot1qPortAcceptableFrameTypes, "8", model.Value{Kind: model.Unsigned, BERType: 0x41, Uint: 1}},
		{"gauge prerequisite", dot1qPortAcceptableFrameTypes, "8", model.Value{Kind: model.Unsigned, BERType: 0x42, Uint: 1}},
		{"mistagged integer", dot1qPortAcceptableFrameTypes, "8", model.Value{Kind: model.Integer, BERType: 0x41, Int: 1}},
		{"mistagged bitmap", dot1qVLANForbiddenEgressPorts, "100", model.Value{Kind: model.Octets, BERType: 6, Bytes: []byte{0}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := typedBridge(t)
			d := f.plan(t, q)
			f.put(t, tc.key, tc.index, tc.value)
			if _, err := f.build(t, q); !errors.Is(err, model.ErrMalformed) {
				t.Errorf("accepted invalid evidence in Build: %v", err)
			}
			if _, err := d.Recheck(t.Context(), f); !errors.Is(err, ErrConflict) || !errors.Is(err, model.ErrMalformed) {
				t.Errorf("bad recheck result: %v", err)
			}
			if bindings, _, err := d.prepare(t.Context(), f, 0); len(bindings) != 0 || !errors.Is(err, ErrConflict) || !errors.Is(err, model.ErrMalformed) {
				t.Errorf("prepared wrong type: %v %v", bindings, err)
			}
			for _, step := range d.Steps {
				applyFixtureStep(f, step)
			}
			f.put(t, dot1qVLANStaticEgressPorts, "100", bitmap(0x81))
			f.put(t, dot1qVLANStaticUntaggedPorts, "100", bitmap(1))
			out, err := Verify(t.Context(), f, Plan{doc: d})
			if !errors.Is(err, ErrUnverified) || !errors.Is(err, model.ErrMalformed) || !out.NeedsReconciliation || out.Final != Uncertain {
				t.Errorf("wrong type passed independent verification: %v %v", out, err)
			}
		})
	}
}

func TestBridgeEvidenceLegacyAndNative(t *testing.T) {
	t.Parallel()
	for _, tagged := range []bool{false, true} {
		f := typedBridge(t)
		if !tagged {
			f.put(t, dot1dBasePortIfIndex, "8", unsigned(42))
			f.put(t, dot1qPortAcceptableFrameTypes, "8", unsigned(1))
		}
		d := f.plan(t, Request{Action: PortVLAN, Interface: 42, VLAN: 100})
		for _, step := range d.Steps {
			applyFixtureStep(f, step)
		}
		f.put(t, dot1qVLANStaticEgressPorts, "100", bitmap(0x81))
		f.put(t, dot1qVLANStaticUntaggedPorts, "100", bitmap(1))
		out, err := Verify(t.Context(), f, Plan{doc: d})
		if err != nil || out.Final != Verified || out.NeedsReconciliation {
			t.Fatal(tagged, out, err)
		}
	}
}

func TestBadPrerequisiteTagCannotBeImported(t *testing.T) {
	t.Parallel()
	d := typedBridge(t).plan(t, Request{Action: PortVLAN, Interface: 42, VLAN: 100})
	changed := false
	for i, v := range d.Resolution.Fields {
		if v.Key == dot1qPortAcceptableFrameTypes {
			d.Resolution.Fields[i].Value = model.Value{Kind: model.Unsigned, BERType: 0x41, Uint: 1}
			changed = true
		}
	}
	if !changed {
		t.Fatal("missing prerequisite")
	}
	wire, err := d.Export()
	if err != nil {
		t.Fatal(err)
	}
	if _, err = Parse(wire); !errors.Is(err, ErrInvalid) {
		t.Fatalf("accepted wrong wire type after re-export: %v", err)
	}
}

func TestChangeIdentityRequiresOIDTag(t *testing.T) {
	t.Parallel()
	f := newFixture("standard")
	id := f.values[objectID]
	id.BERType = 0x06
	f.values[objectID] = id
	if _, err := Identity(t.Context(), f); err != nil {
		t.Fatal(err)
	}
	id.BERType = 0x04
	f.values[objectID] = id
	if _, err := Identity(t.Context(), f); !errors.Is(err, ErrConflict) {
		t.Fatalf("accepted mistagged identity: %v", err)
	}
}
