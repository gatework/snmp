package change

import (
	"context"
	"errors"
	"testing"

	"github.com/gatework/snmp/internal/model"
)

func TestMandatoryBridgeEffects(t *testing.T) {
	for _, driver := range []string{"layer2.hp", "layer3.extreme"} {
		t.Run(driver, func(t *testing.T) {
			f := bridgeFixture(t, driver)
			f.put(t, dot1qPortAcceptableFrameTypes, "8", integer(1))
			f.put(t, dot1qVLANStaticEgressPorts, "10", bitmap(3))
			f.put(t, dot1qVLANStaticUntaggedPorts, "100", bitmap(0))
			q := Request{Action: PortVLAN, Interface: 42, VLAN: 100}
			for _, edit := range []func(*Document){
				func(d *Document) { d.Effects = nil },
				func(d *Document) { d.Effects = d.Effects[:1] },
				func(d *Document) { d.Effects[1].Expected = bitmap(0x81) },
				func(d *Document) { d.Effects[0].Expected = bitmap(0x80) },
				func(d *Document) { d.Effects[0].Expected = bitmap(0x01) },
			} {
				d := f.plan(t, q)
				edit(&d)
				raw, err := d.Export()
				if err != nil {
					t.Fatal(err)
				}
				if _, err = Parse(raw); !errors.Is(err, ErrInvalid) {
					t.Errorf("accepted incomplete or wrong membership, %v", err)
				}
			}
		})
	}
}

func applyFixtureStep(f *fixture, step []Assignment) {
	for _, a := range step {
		if a.After.Kind == model.Missing {
			delete(f.values, a.OID)
		} else {
			f.values[a.OID] = a.After
		}
	}
}

func TestTargetMovedAtReadback(t *testing.T) {
	for _, tc := range []struct {
		driver          string
		q               Request
		src, dst, index string
		before          model.Value
	}{
		{"layer2.catalyst", Request{Action: PortName, Interface: 42, Text: "new"}, portIfIndex, portName, "2.5", octets([]byte("old"))},
		{"layer2.c2900", Request{Action: PortSpeed, Interface: 42, Mbps: 100}, c2900PortIfIndex, c2900PortAdminSpeed, "2.5", integer(1)},
		{"layer2.hp", Request{Action: PortVLAN, Interface: 42, VLAN: 100}, dot1dBasePortIfIndex, dot1qPvid, "8", unsigned(10)},
		{"layer2.hp", Request{Action: TagVLAN, Interface: 42, VLAN: 100}, dot1dBasePortIfIndex, dot1qPvid, "8", unsigned(10)},
		{"layer3.extreme", Request{Action: TagVLAN, Interface: 42, VLAN: 100}, dot1dBasePortIfIndex, dot1qPvid, "8", unsigned(10)},
		{"layer2.hp4000", Request{Action: VLANName, VLAN: 100, Text: "new"}, hpVLANDot1QID, hpVLANIdentName, "9", octets([]byte("old"))},
	} {
		t.Run(tc.driver, func(t *testing.T) {
			f := bridgeFixture(t, tc.driver)
			f.put(t, dot1qPortAcceptableFrameTypes, "8", integer(1))
			f.put(t, dot1qVLANStaticEgressPorts, "10", bitmap(3))
			f.put(t, dot1qVLANStaticUntaggedPorts, "100", bitmap(0))
			id := int64(42)
			if tc.src == hpVLANDot1QID {
				id = 100
			}
			f.put(t, tc.src, tc.index, integer(id))
			f.put(t, tc.dst, tc.index, tc.before)
			d := f.plan(t, tc.q)
			calls := 0
			e := Executor{Fresh: func() model.Reader { return f }, SetOnce: func(context.Context, []model.VarBind, int) (bool, error) {
				applyFixtureStep(f, d.Steps[calls])
				calls++
				f.put(t, tc.src, tc.index, integer(id+1))
				return true, nil
			}}
			p := Plan{doc: d}
			out, err := e.Execute(t.Context(), p)
			if calls != 1 || !errors.Is(err, ErrUnverified) || !errors.Is(err, ErrConflict) || len(out.Steps) == 0 || out.Steps[0].State != Uncertain {
				t.Errorf("confirmed moved target: %v %v", out, err)
			}
			if _, err = Verify(t.Context(), f, p); !errors.Is(err, ErrConflict) || !errors.Is(err, ErrUnverified) {
				t.Errorf("verified stale value %v", err)
			}
		})
	}
}

func TestPhaseBoundaries(t *testing.T) {
	for _, driver := range []string{"layer3.extreme", "layer2.hp4000", "layer3.foundry"} {
		t.Run(driver, func(t *testing.T) {
			f := newFixture(driver)
			switch driver {
			case "layer3.extreme":
				f.put(t, extremeVLANEncapsIfTag, "61", integer(100))
				f.put(t, extremeVLANEncapsIfTag, "62", integer(10))
				f.put(t, ifStackStatus, "71.61", integer(1))
				f.put(t, ifStackStatus, "72.62", integer(1))
				f.put(t, ifStackStatus, "72.42", integer(1))
				f.put(t, ifStackStatus, "62.42", integer(1))
			case "layer2.hp4000":
				f.put(t, hpVLANDot1QID, "9", integer(100))
				f.put(t, hpVLANDot1QID, "3", integer(10))
				f.put(t, hpVLANMemberTagged2, "3.42", integer(2))
				f.put(t, hpVLANMemberTagged2, "9.42", integer(3))
			case "layer3.foundry":
				f.put(t, snVLANByPortCfgVLANID, "100", integer(100))
				f.put(t, snVLANByPortMemberTagMode, "10.42", integer(2))
				f.put(t, snVLANByPortMemberRowStatus, "10.42", integer(2))
				f.put(t, snVLANByPortMemberTagMode, "100.42", integer(1))
				f.put(t, snVLANByPortMemberRowStatus, "100.42", integer(2))
			}
			d := f.plan(t, Request{Action: PortVLAN, Interface: 42, VLAN: 100})
			n := 0
			e := Executor{Fresh: func() model.Reader { return f }, SetOnce: func(context.Context, []model.VarBind, int) (bool, error) {
				step := d.Steps[n]
				applyFixtureStep(f, step)
				if driver == "layer3.extreme" && n == 1 {
					f.put(t, ifStackStatus, "0.42", integer(1))
				}
				if step[0].Key == snVLANByPortMemberRowStatus && step[0].After.Kind == model.Missing {
					b, _ := lookup(snVLANByPortMemberTagMode)
					delete(f.values, model.OID(b.OID+"."+step[0].Index))
				}
				n++
				return true, nil
			}}
			p := Plan{doc: d}
			out, err := e.Execute(t.Context(), p)
			if err != nil || n != 3 || out.Final != Verified || out.NeedsReconciliation {
				t.Fatalf("%+v %v", out, err)
			}
			for _, step := range out.Steps {
				if step.State != Verified || !step.Attempted {
					t.Fatal(step)
				}
			}
			if out, err = Verify(t.Context(), f, p); err != nil || out.Final != Verified || len(out.Steps) != 0 || out.NeedsReconciliation {
				t.Fatal(out, err)
			}
		})
	}
}

func TestResolutionDetachedAndValidated(t *testing.T) {
	f := bridgeFixture(t, "layer3.extreme")
	f.put(t, dot1qVLANStaticUntaggedPorts, "100", bitmap(0))
	d := f.plan(t, Request{Action: PortVLAN, Interface: 42, VLAN: 100})
	p := Plan{doc: d}
	x, ok := p.Resolution()
	if !ok || x.Resolver != "extreme" || x.Branch != bridgeBranch || x.Bit == nil || *x.Bit != 7 || x.Tables[1].Rows["8"] != 42 {
		t.Fatal(x)
	}
	hash := p.Digest()
	*x.Bit = 5
	x.Tables[1].Rows["8"] = 43
	x.Fields[0].Value.Bytes[0] = 0xff
	if p.Digest() != hash {
		t.Fatal("resolution aliases plan")
	}
	for _, edit := range []func(*Resolution){
		func(x *Resolution) { x.Bit = nil },
		func(x *Resolution) { x.Branch = "encapsulation" },
		func(x *Resolution) { x.Tables = nil },
		func(x *Resolution) { x.Tables[1].Rows["9"] = 42 },
		func(x *Resolution) { x.Fields = nil },
	} {
		r, _ := p.Resolution()
		edit(&r)
		d.Resolution = &r
		raw, err := d.Export()
		if err != nil {
			t.Fatal(err)
		}
		if _, err = Parse(raw); !errors.Is(err, ErrInvalid) {
			t.Errorf("accepted altered proof %+v: %v", r, err)
		}
	}
}

func TestChangeNeedsReconciliation(t *testing.T) {
	for _, mode := range []string{"complete", "unconfirmed", "moved after step", "tagged egress", "untagged drift"} {
		t.Run(mode, func(t *testing.T) {
			f := hpAccessFixture(t)
			d := f.plan(t, Request{Action: PortVLAN, Interface: 42, VLAN: 100})
			n := 0
			fresh := 0
			e := Executor{Fresh: func() model.Reader {
				fresh++
				if fresh == 6 && mode == "untagged drift" {
					f.put(t, dot1qVLANStaticUntaggedPorts, "100", bitmap(0))
				}
				if fresh == 4 && mode == "moved after step" {
					f.put(t, dot1qPvid, "8", unsigned(10))
				}
				return f
			}, SetOnce: func(context.Context, []model.VarBind, int) (bool, error) {
				applyFixtureStep(f, d.Steps[n])
				if mode != "tagged egress" {
					f.put(t, dot1qVLANStaticUntaggedPorts, "100", bitmap(1))
				}
				if mode != "unconfirmed" {
					f.put(t, dot1qVLANStaticEgressPorts, "100", bitmap(0x81))
				}
				n++
				return true, nil
			}}
			out, err := e.Execute(t.Context(), Plan{doc: d})
			if mode == "complete" {
				if err != nil || out.Final != Verified || n != 2 || out.NeedsReconciliation {
					t.Fatal(out, err)
				}
				return
			}
			if mode == "untagged drift" {
				if n != 2 || !errors.Is(err, ErrUnverified) || out.Final != Uncertain || !out.NeedsReconciliation {
					t.Fatal("confirmed a tagged final state", out, err)
				}
				got, err := Verify(t.Context(), f, Plan{doc: d})
				if !errors.Is(err, ErrUnverified) || got.Final != Uncertain || !got.NeedsReconciliation {
					t.Fatal("confirmed a tagged independent readback", got, err)
				}
				return
			}
			if n != 1 || !errors.Is(err, ErrConflict) || !errors.Is(err, ErrUnverified) || !out.Steps[0].Attempted || out.Steps[1].Attempted || out.Steps[1].State != Pending || !out.NeedsReconciliation || out.Final != Uncertain {
				t.Errorf("removed old membership without proof %+v %v", out, err)
			}
		})
	}
}

func TestChangeReservesAllRemainingPhases(t *testing.T) {
	errBudget := errors.New("insufficient test wire budget")
	f := newFixture("layer2.baystack")
	f.put(t, rcPortAutoNegotiate, "7", integer(1))
	f.put(t, rcPortAdminSpeed, "7", integer(4))
	d := f.plan(t, Request{Action: PortSpeed, Interface: 7, Mbps: 100})
	sent := false
	e := Executor{Fresh: func() model.Reader { return f }, SetOnce: func(_ context.Context, _ []model.VarBind, reserve int) (bool, error) {
		// One immediate readback, two preflight reads, one more SET,
		// one readback and two final observations after this transmission.
		if reserve != 7 {
			t.Errorf("reserved %d subsequent requests", reserve)
		}
		if reserve > 6 {
			return false, errBudget
		}
		sent = true
		return true, nil
	}}
	out, err := e.Execute(t.Context(), Plan{doc: d})
	if !errors.Is(err, errBudget) || sent || out.Final != Pending || out.NeedsReconciliation || out.Steps[0].Attempted {
		t.Fatal(out, err)
	}
}

func TestChangeFinalEffectsIndependentOfStepHistory(t *testing.T) {
	f := bridgeFixture(t, "layer3.extreme")
	f.put(t, dot1qVLANStaticUntaggedPorts, "100", bitmap(0))
	d := f.plan(t, Request{Action: PortVLAN, Interface: 42, VLAN: 100})
	e := Executor{Fresh: func() model.Reader { return f }, SetOnce: func(context.Context, []model.VarBind, int) (bool, error) {
		applyFixtureStep(f, d.Steps[0])
		return true, nil
	}}
	p := Plan{doc: d}
	out, err := e.Execute(t.Context(), p)
	if !errors.Is(err, ErrUnverified) || out.Steps[0].State != Verified || !out.Steps[0].Attempted || !out.NeedsReconciliation || out.Final != Uncertain {
		t.Fatal(out, err)
	}
	f.put(t, dot1qVLANStaticEgressPorts, "100", bitmap(0x81))
	f.put(t, dot1qVLANStaticUntaggedPorts, "100", bitmap(1))
	final, err := Verify(t.Context(), f, p)
	if err != nil || final.NeedsReconciliation || final.Final != Verified || len(final.Steps) != 0 {
		t.Fatal(final, err)
	}
}

func TestChangeDynamicTableConflict(t *testing.T) {
	for _, source := range []string{"bayhub", "vtp", "stack-mode", "extreme", "extreme-tag", "rapid"} {
		t.Run(source, func(t *testing.T) {
			f := newFixture("layer3.c6500")
			q := Request{Action: PortVLAN, VLAN: 100, Interface: 42}
			switch source {
			case "bayhub":
				f.driver = "layer1.bayhub"
				f.put(t, sysObjectID, "", model.Value{Kind: model.ObjectID, OID: "1.3.6.1.4.1.45.3.26.1"})
				f.put(t, s5EnPortBrdIndx, "6.2", integer(6))
				f.put(t, s5EnPortIndx, "6.2", integer(2))
				f.put(t, s5EnPortPartStatus, "6.2", integer(2))
				q = Request{Action: PortAdmin, Interface: 281}
			case "vtp":
				f.put(t, ifIndex, "42", integer(42))
				f.put(t, vtpVLANState, "1.100", integer(1))
				f.put(t, vmVLAN, "42", integer(10))
			case "stack-mode":
				f.put(t, portIfIndex, "5.6", integer(42))
				f.put(t, portAdminSpeed, "5.6", integer(1))
				q = Request{Action: PortSpeed, Interface: 42, Mbps: 100}
			case "extreme", "extreme-tag":
				f.driver = "layer3.extreme"
				f.put(t, extremeVLANEncapsIfTag, "61", integer(100))
				f.put(t, ifStackStatus, "71.61", integer(1))
			case "rapid":
				f.driver = "layer2.baystack"
				f.put(t, ifIndex, "42", integer(42))
				f.put(t, rcVLANID, "100", integer(100))
				f.put(t, rcVLANPortDefaultVLANID, "42", integer(10))
				f.put(t, rcVLANPortMembers, "100", octets([]byte{0, 0, 0, 0, 0, 0x20}))
				q.Action = PortPVID
			}
			d := f.plan(t, q)
			applyFixtureStep(f, d.Steps[0])
			switch source {
			case "bayhub":
				f.put(t, s5EnPortBrdIndx, "6.2", integer(9))
			case "vtp":
				f.put(t, vtpVLANState, "2.100", integer(1))
			case "stack-mode":
				f.put(t, cvsSwitchMode, "", integer(2))
			case "extreme":
				f.put(t, ifStackStatus, "72.61", integer(1))
			case "extreme-tag":
				f.put(t, extremeVLANEncapsIfTag, "61", integer(200))
			case "rapid":
				f.put(t, ifIndex, "42", integer(43))
			}
			out, err := Verify(t.Context(), f, Plan{doc: d})
			if !errors.Is(err, ErrConflict) || !errors.Is(err, ErrUnverified) || out.Final != Uncertain || !out.NeedsReconciliation {
				t.Fatal(out, err)
			}
		})
	}
}

func rapidMoveFixture(t *testing.T, alreadyMember bool) (*fixture, Document) {
	t.Helper()
	f := newFixture("layer2.baystack")
	f.put(t, ifIndex, "7", integer(7))
	f.put(t, rcVLANID, "100", integer(100))
	f.put(t, rcVLANPortPerformTagging, "7", integer(4))
	f.put(t, rcVLANPortDefaultVLANID, "7", integer(10))
	f.put(t, rcVLANNotAllowToJoin, "100", bitmap(0))
	f.put(t, rcVLANPortMembers, "10", bitmap(0x41))
	f.put(t, rcVLANPortMembers, "100", bitmap(0x80))
	if alreadyMember {
		f.put(t, rcVLANPortMembers, "100", bitmap(0x81))
	}
	return f, f.plan(t, Request{Action: PortVLAN, Interface: 7, VLAN: 100})
}

func TestRapidRechecksPVIDBeforeOldMembershipRemoval(t *testing.T) {
	for _, tc := range []struct {
		name          string
		alreadyMember bool
		beforeRemoval int64
		wantSends     int
	}{
		{"stable", false, 10, 3},
		{"drifted", false, 20, 1},
		{"premature target", false, 100, 1},
		{"existing membership", true, 20, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, d := rapidMoveFixture(t, tc.alreadyMember)
			var phase, sends int
			e := Executor{Fresh: func() model.Reader {
				phase++
				if tc.alreadyMember && phase == 2 {
					f.put(t, rcVLANPortDefaultVLANID, "7", integer(tc.beforeRemoval))
				}
				return f
			}, SetOnce: func(_ context.Context, _ []model.VarBind, reserve int) (bool, error) {
				if !tc.alreadyMember && sends == 0 && reserve != 38 {
					t.Errorf("expected full three-phase reserve including PVID recheck, got %d", reserve)
				}
				applyFixtureStep(f, d.Steps[sends])
				sends++
				if !tc.alreadyMember && sends == 1 {
					f.put(t, rcVLANPortDefaultVLANID, "7", integer(tc.beforeRemoval))
				}
				return true, nil
			}}
			out, err := e.Execute(t.Context(), Plan{doc: d})
			if sends != tc.wantSends {
				t.Fatalf("unexpected SET count %d, expected %d", sends, tc.wantSends)
			}
			if tc.beforeRemoval == 10 {
				if err != nil || out.Final != Verified {
					t.Fatal(out, err)
				}
				return
			}
			if !errors.Is(err, ErrConflict) || out.Steps[sends].Attempted || out.Steps[sends].State != Pending || out.NeedsReconciliation != (sends > 0) {
				t.Fatal(out, err)
			}
			old, ok := lookup(rcVLANPortMembers)
			if !ok || !equal(f.values[model.OID(old.OID+".10")], bitmap(0x41)) {
				t.Fatal("removed previous membership after PVID drift")
			}
		})
	}
}
