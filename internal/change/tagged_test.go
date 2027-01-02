package change

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/gatework/snmp/internal/model"
)

func rapidTaggedFixture(t *testing.T, driver string, action Operation) (*fixture, Request) {
	t.Helper()
	f := newFixture(driver)
	f.put(t, ifIndex, "7", integer(7))
	f.put(t, rcVLANID, "100", integer(100))
	f.put(t, rcVLANNotAllowToJoin, "100", bitmap(0))
	f.put(t, rcVLANPortPerformTagging, "7", integer(4))
	f.put(t, rcVLANPortDefaultVLANID, "7", integer(10))
	members := bitmap(0x40)
	if action == UntagVLAN {
		members = bitmap(0x41)
	}
	f.put(t, rcVLANPortMembers, "100", members)
	return f, Request{Action: action, Interface: 7, VLAN: 100}
}

func TestRapidTaggedModes(t *testing.T) {
	for _, tc := range []struct {
		name              string
		mode, pvid, extra model.Value
		add, remove       bool
	}{
		{"untag all", integer(2), integer(10), missing(), false, false},
		{"tag all", integer(1), integer(10), integer(2), true, true},
		{"tag all without known PVID", integer(1), missing(), integer(2), true, false},
		{"never remove PVID", integer(1), integer(100), integer(2), true, false},
		{"legacy native", integer(1), integer(100), integer(1), false, false},
		{"legacy tagged", integer(1), integer(10), integer(1), true, true},
		{"unknown default", integer(1), integer(100), missing(), false, false},
		{"invalid default", integer(1), integer(10), integer(3), false, false},
		{"tag PVID only", integer(3), integer(100), missing(), true, false},
		{"other VLAN untagged", integer(3), integer(10), missing(), false, false},
		{"untag PVID only", integer(4), integer(10), missing(), true, true},
		{"PVID untagged", integer(4), integer(100), missing(), false, false},
		{"no PVID", integer(4), integer(0), missing(), false, false},
		{"missing PVID", integer(4), missing(), missing(), false, false},
		{"out of range PVID", integer(4), integer(4095), missing(), false, false},
		{"missing mode on trunk", missing(), integer(10), integer(2), true, true},
		{"missing mode on access", missing(), integer(10), integer(1), false, false},
		{"missing port type", missing(), integer(10), missing(), false, false},
		{"invalid mode", integer(5), integer(10), integer(2), false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, action := range []Operation{TagVLAN, UntagVLAN} {
				f, q := rapidTaggedFixture(t, "layer3.voss", action)
				f.put(t, rcVLANPortPerformTagging, "7", tc.mode)
				f.put(t, rcVLANPortDefaultVLANID, "7", tc.pvid)
				f.put(t, rcVLANPortUntagDefaultVLAN, "7", tc.extra)
				f.put(t, rcVLANPortType, "7", tc.extra)
				allowed, want := tc.add, bitmap(0x41)
				if action == UntagVLAN {
					allowed, want = tc.remove, bitmap(0x40)
				}
				if allowed {
					checkSet(t, f.plan(t, q), 0, 0, rcVLANPortMembers, "100", want)
					continue
				}
				if d, err := f.build(t, q); !errors.Is(err, ErrConflict) || errors.Is(err, ErrAlreadySatisfied) || len(d.Steps) != 0 {
					t.Fatalf("%s: %v %v", action, d, err)
				}
			}
		})
	}
}

func TestTaggedPlanRequiresRecordedEvidence(t *testing.T) {
	for _, driver := range []string{"layer2.hp", "layer3.voss"} {
		t.Run(driver, func(t *testing.T) {
			var d Document
			var key string
			if driver == "layer2.hp" {
				f := hpAccessFixture(t)
				f.put(t, dot1qPortAcceptableFrameTypes, "8", integer(2))
				f.put(t, dot1qPvid, "8", unsigned(100))
				d = f.plan(t, Request{Action: TagVLAN, Interface: 42, VLAN: 100})
				key = dot1qVLANStaticUntaggedPorts
			} else {
				f, q := rapidTaggedFixture(t, driver, TagVLAN)
				d = f.plan(t, q)
				key = rcVLANPortPerformTagging
			}
			d.Resolution.Fields = slices.DeleteFunc(d.Resolution.Fields, func(v Input) bool { return v.Key == key })
			raw, err := d.Export()
			if err != nil {
				t.Fatal(err)
			}
			if _, err := ParsePlan(raw); !errors.Is(err, ErrInvalid) {
				t.Fatalf("accepted a plan without %s: %v", key, err)
			}
		})
	}
}

func TestTaggedObservationFailures(t *testing.T) {
	for _, tc := range []struct {
		name string
		mode model.Value
		want error
	}{
		{"hidden column", model.Value{Kind: model.Missing, BERType: 0x80}, model.ErrNoSuchObject},
		{"wrong tag", model.Value{Kind: model.Integer, Int: 4, BERType: 0x42}, model.ErrMalformed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, q := rapidTaggedFixture(t, "layer2.baystack", TagVLAN)
			f.put(t, rcVLANPortPerformTagging, "7", tc.mode)
			f.put(t, rcVLANPortType, "7", integer(2))
			if d, err := f.build(t, q); !errors.Is(err, tc.want) || len(d.Steps) != 0 {
				t.Fatal(d, err)
			}
		})
	}
	for _, tc := range []struct {
		name   string
		native model.Value
		want   error
	}{
		{"missing", missing(), ErrConflict},
		{"short", octets(nil), ErrConflict},
		{"native without egress", bitmap(1), ErrConflict},
		{"wrong tag", model.Value{Kind: model.Octets, BERType: 6, Bytes: []byte{0}}, model.ErrMalformed},
	} {
		t.Run("HP "+tc.name, func(t *testing.T) {
			f := hpAccessFixture(t)
			f.put(t, dot1qPortAcceptableFrameTypes, "8", integer(2))
			f.put(t, dot1qVLANStaticUntaggedPorts, "100", tc.native)
			d, err := f.build(t, Request{Action: TagVLAN, Interface: 42, VLAN: 100})
			if !errors.Is(err, tc.want) || len(d.Steps) != 0 {
				t.Fatal(d, err)
			}
		})
	}
}

func TestTaggedMembershipGuards(t *testing.T) {
	for _, tc := range []struct {
		driver string
		action Operation
		field  string
	}{
		{"layer2.baystack", TagVLAN, rcVLANPortPerformTagging},
		{"layer3.passport", UntagVLAN, rcVLANPortPerformTagging},
		{"layer3.voss", TagVLAN, rcVLANPortDefaultVLANID},
		{"layer3.voss", UntagVLAN, rcVLANPortDefaultVLANID},
		{"layer3.passport", TagVLAN, rcVLANPortUntagDefaultVLAN},
		{"layer2.baystack", UntagVLAN, rcVLANPortType},
		{"layer2.hp", TagVLAN, dot1qVLANStaticUntaggedPorts},
	} {
		t.Run(tc.driver+"/"+string(tc.action)+"/"+tc.field, func(t *testing.T) {
			for phase, name := range []string{"stable", "approved", "before SET", "readback", "later verification"} {
				t.Run(name, func(t *testing.T) {
					if tc.driver == "layer2.hp" {
						f := hpAccessFixture(t)
						d := f.plan(t, Request{Action: TagVLAN, Interface: 42, VLAN: 100})
						checkSet(t, d, 0, 0, dot1qVLANStaticEgressPorts, "100", bitmap(0x81))
						checkTaggedGuard(t, f, d, phase, func() { f.put(t, tc.field, "100", bitmap(1)) })
						return
					}
					f, q := rapidTaggedFixture(t, tc.driver, tc.action)
					drift := integer(2)
					switch tc.field {
					case rcVLANPortDefaultVLANID:
						drift = integer(100)
					case rcVLANPortUntagDefaultVLAN:
						f.put(t, rcVLANPortPerformTagging, "7", integer(1))
						f.put(t, rcVLANPortDefaultVLANID, "7", integer(100))
						f.put(t, tc.field, "7", integer(2))
						drift = integer(1)
					case rcVLANPortType:
						f.put(t, rcVLANPortPerformTagging, "7", missing())
						f.put(t, tc.field, "7", integer(2))
						drift = integer(1)
					}
					checkTaggedGuard(t, f, f.plan(t, q), phase, func() { f.put(t, tc.field, "7", drift) })
				})
			}
		})
	}
}

func checkTaggedGuard(t *testing.T, f *fixture, d Document, phase int, drift func()) {
	t.Helper()
	if len(d.Steps) != 1 || len(d.Steps[0]) != 1 || len(d.Effects) != 0 {
		t.Fatalf("expected a single membership write: %v", d)
	}
	p := Plan{doc: d}
	var fresh, sends int
	e := Executor{Fresh: func() model.Reader {
		fresh++
		if fresh == phase {
			drift()
		}
		return f
	}, SetOnce: func(_ context.Context, bindings []model.VarBind, reserve int) (bool, error) {
		sends++
		a := d.Steps[0][0]
		if len(bindings) != 1 || bindings[0].OID != a.OID || !equal(bindings[0].Value, a.Set) || reserve < 1+len(d.Resolution.Fields) {
			t.Fatalf("unexpected SET or missing readback budget: %v %d", bindings, reserve)
		}
		applyFixtureStep(f, d.Steps[0])
		return true, nil
	}}
	out, err := e.Execute(t.Context(), p)
	if phase == 1 || phase == 2 {
		if !errors.Is(err, ErrConflict) || errors.Is(err, ErrAlreadySatisfied) || sends != 0 || out.Final != Pending || out.NeedsReconciliation {
			t.Fatalf("drift before SET: %v %v, sends=%d", out, err, sends)
		}
		return
	}
	if sends != 1 || len(out.Steps) != 1 || !out.Steps[0].Attempted {
		t.Fatalf("expected one attempt: %v %v, sends=%d", out, err, sends)
	}
	checkOutcome := func(result Result, cause error, stable bool) {
		t.Helper()
		if stable {
			if cause != nil || result.Final != Verified || result.NeedsReconciliation {
				t.Fatal(result, cause)
			}
		} else if !errors.Is(cause, ErrConflict) || !errors.Is(cause, ErrUnverified) || result.Final != Uncertain || !result.NeedsReconciliation {
			t.Fatal(result, cause)
		}
	}
	checkOutcome(out, err, phase != 3)
	if out.Steps[0].State != out.Final {
		t.Fatal(out)
	}
	check, err := Verify(t.Context(), e.Fresh(), p)
	checkOutcome(check, err, phase == 0)
}
