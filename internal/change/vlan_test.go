package change

import (
	"errors"
	"testing"

	"github.com/gatework/snmp/internal/model"
)

func bitmap(b byte) model.Value { return octets([]byte{b}) }

func TestRapidNegotiation(t *testing.T) {
	for _, tt := range []struct {
		request       Request
		dest          string
		before, after int64
	}{
		{Request{Action: PortSpeed, Interface: 7, Mbps: 25000}, rcPortAdminSpeed, 6, 7},
		{Request{Action: PortDuplex, Interface: 7, Duplex: "full"}, rcPortAdminDuplex, 1, 2},
	} {
		f := newFixture("layer2.baystack")
		f.put(t, rcPortAutoNegotiate, "7", integer(1))
		f.put(t, tt.dest, "7", integer(tt.before))
		d := f.plan(t, tt.request)
		checkSet(t, d, 0, 0, rcPortAutoNegotiate, "7", integer(2))
		checkSet(t, d, 1, 0, tt.dest, "7", integer(tt.after))
		f.put(t, rcPortAutoNegotiate, "7", integer(2))
		q := Request{Action: tt.request.Action, Interface: 7}
		if q.Action == PortDuplex {
			q.Duplex = "auto"
		}
		d = f.plan(t, q)
		checkSet(t, d, 0, 0, rcPortAutoNegotiate, "7", integer(1))
	}
}

func TestRapidVLAN(t *testing.T) {
	for _, profile := range []string{"layer2.baystack", "layer3.passport"} {
		t.Run(profile, func(t *testing.T) {
			f := newFixture(profile)
			f.put(t, ifIndex, "7", integer(7))
			f.put(t, rcVLANPortPerformTagging, "7", integer(4))
			f.put(t, rcVLANID, "100", integer(100))
			f.put(t, rcVLANPortDefaultVLANID, "7", integer(10))
			f.put(t, rcVLANPortMembers, "100", bitmap(0x80))
			f.put(t, rcVLANNotAllowToJoin, "100", bitmap(0))
			q := Request{Action: PortVLAN, Interface: 7, VLAN: 100}
			if _, err := f.build(t, q); !errors.Is(err, ErrConflict) {
				t.Fatal("missing old VLAN allowed", err)
			}
			f.put(t, rcVLANPortMembers, "10", bitmap(0x41))
			d := f.plan(t, q)
			checkSet(t, d, 0, 0, rcVLANPortMembers, "100", bitmap(0x81))
			checkSet(t, d, 1, 0, rcVLANPortMembers, "10", bitmap(0x40))
			checkSet(t, d, 2, 0, rcVLANPortDefaultVLANID, "7", integer(100))
			q.Action = TagVLAN
			checkSet(t, f.plan(t, q), 0, 0, rcVLANPortMembers, "100", bitmap(0x81))
			f.put(t, rcVLANNotAllowToJoin, "100", bitmap(1))
			if _, err := f.build(t, q); !errors.Is(err, ErrConflict) {
				t.Fatal("forbidden port allowed", err)
			}
			if _, err := d.Recheck(t.Context(), f); !errors.Is(err, ErrConflict) {
				t.Fatal("forbidden port change ignored", err)
			}
			f.put(t, rcVLANNotAllowToJoin, "100", bitmap(0))
			q.Action = PortPVID
			if _, err := f.build(t, q); !errors.Is(err, ErrConflict) {
				t.Fatal("nonmember allowed", err)
			}
			f.put(t, rcVLANPortMembers, "100", bitmap(0x81))
			checkSet(t, f.plan(t, q), 0, 0, rcVLANPortDefaultVLANID, "7", integer(100))
			q.Action = UntagVLAN
			checkSet(t, f.plan(t, q), 0, 0, rcVLANPortMembers, "100", bitmap(0x80))
			q.Action = PortVLAN
			f.put(t, rcVLANPortPerformTagging, "7", integer(1))
			f.put(t, rcVLANPortUntagDefaultVLAN, "7", integer(2))
			if _, err := f.build(t, q); !errors.Is(err, ErrConflict) {
				t.Fatal("tag-all port allowed", err)
			}
			f.put(t, rcVLANPortUntagDefaultVLAN, "7", integer(1))
			checkSet(t, f.plan(t, q), 0, 0, rcVLANPortMembers, "10", bitmap(0x40))
		})
	}
}

func TestRapidLifecycle(t *testing.T) {
	f := newFixture("layer2.baystack")
	create := Request{Action: CreateVLAN, VLAN: 100, Text: "blue"}
	d := f.plan(t, create)
	checkSet(t, d, 0, 0, rcVLANName, "100", octets([]byte("blue")))
	checkSet(t, d, 0, 1, rcVLANRowStatus, "100", integer(4))
	if d.Steps[0][1].After.Int != 1 || d.Steps[0][1].Before.Kind != model.Missing {
		t.Fatal(d.Steps)
	}
	f.put(t, rcVLANID, "100", integer(100))
	f.put(t, rcVLANRowStatus, "100", integer(1))
	if _, err := f.build(t, create); !errors.Is(err, ErrConflict) {
		t.Fatal(err)
	}
	d = f.plan(t, Request{Action: DeleteVLAN, VLAN: 100})
	checkSet(t, d, 0, 0, rcVLANRowStatus, "100", integer(6))
	if d.Steps[0][0].After.Kind != model.Missing {
		t.Fatal(d.Steps)
	}
}

func bridgeFixture(t *testing.T, profile string) *fixture {
	t.Helper()
	f := newFixture(profile)
	f.put(t, dot1dBasePortIfIndex, "8", integer(42))
	f.put(t, dot1qVLANStaticEgressPorts, "100", bitmap(0x80))
	f.put(t, dot1qVLANForbiddenEgressPorts, "100", bitmap(0))
	f.put(t, dot1qPvid, "8", unsigned(10))
	return f
}

func hpAccessFixture(t *testing.T) *fixture {
	t.Helper()
	f := bridgeFixture(t, "layer2.hp")
	f.put(t, dot1qPortAcceptableFrameTypes, "8", integer(1))
	f.put(t, dot1qVLANStaticEgressPorts, "10", bitmap(3))
	f.put(t, dot1qVLANStaticUntaggedPorts, "100", bitmap(0))
	return f
}

func TestHPAccess(t *testing.T) {
	q := Request{Action: PortVLAN, Interface: 42, VLAN: 100}
	f := bridgeFixture(t, "layer2.hp")
	f.put(t, dot1qPortAcceptableFrameTypes, "8", integer(1))
	f.put(t, dot1qVLANStaticUntaggedPorts, "100", bitmap(0))
	if _, err := f.build(t, q); !errors.Is(err, ErrConflict) {
		t.Fatal("missing old membership allowed", err)
	}
	f.put(t, dot1qVLANStaticEgressPorts, "10", bitmap(0x03))
	f.put(t, dot1qVLANStaticUntaggedPorts, "100", missing())
	if _, err := f.build(t, q); !errors.Is(err, ErrConflict) {
		t.Fatal("absent untagged bitmap accepted", err)
	}
	for _, v := range []model.Value{bitmap(1), octets(nil)} {
		f.put(t, dot1qVLANStaticUntaggedPorts, "100", v)
		if _, err := f.build(t, q); !errors.Is(err, ErrConflict) {
			t.Fatal("inconsistent or short untagged bitmap accepted", err)
		}
	}
	f.put(t, dot1qVLANStaticUntaggedPorts, "100", model.Value{Kind: model.Octets, BERType: 6, Bytes: []byte{0}})
	if _, err := f.build(t, q); !errors.Is(err, model.ErrMalformed) {
		t.Fatal("mistagged untagged bitmap accepted", err)
	}
	f.put(t, dot1qVLANStaticUntaggedPorts, "100", bitmap(0x80))
	d := f.plan(t, q)
	checkSet(t, d, 0, 0, dot1qPvid, "8", unsigned(100))
	checkSet(t, d, 1, 0, dot1qVLANStaticEgressPorts, "10", bitmap(0x02))
	f.put(t, dot1qPortAcceptableFrameTypes, "8", integer(2))
	if len(d.Effects) != 2 || d.Effects[1].Key != dot1qVLANStaticUntaggedPorts || !equal(d.Effects[1].Expected, bitmap(0x81)) {
		t.Fatal("unexpected untagged postcondition", d.Effects)
	}
	if _, err := f.build(t, q); !errors.Is(err, ErrConflict) {
		t.Fatal("access VLAN on tagged-only port", err)
	}
	q.Action = TagVLAN
	checkSet(t, f.plan(t, q), 0, 0, dot1qVLANStaticEgressPorts, "100", bitmap(0x81))
	f.put(t, dot1qVLANForbiddenEgressPorts, "100", bitmap(1))
	if _, err := f.build(t, q); !errors.Is(err, ErrConflict) {
		t.Fatal("forbidden membership accepted", err)
	}
}

func TestHP4000(t *testing.T) {
	f := newFixture("layer2.hp4000")
	f.put(t, hpVLANDot1QID, "9", integer(100))
	f.put(t, hpVLANMemberTagged2, "3.42", integer(2))
	f.put(t, hpVLANMemberTagged2, "9.42", integer(3))
	d := f.plan(t, Request{Action: PortVLAN, Interface: 42, VLAN: 100})
	checkSet(t, d, 0, 0, hpVLANMemberTagged2, "3.42", integer(1))
	checkSet(t, d, 1, 0, hpVLANMemberTagged2, "9.42", integer(2))
	checkSet(t, d, 2, 0, hpVLANMemberTagged2, "3.42", integer(3))
	if d.Steps[2][0].Before.Int != 1 || len(d.Final()) != 2 {
		t.Fatal(d.Steps)
	}
	d = f.plan(t, Request{Action: TagVLAN, Interface: 42, VLAN: 100})
	checkSet(t, d, 0, 0, hpVLANMemberTagged2, "9.42", integer(1))
}

func TestExtremeBridge(t *testing.T) {
	f := bridgeFixture(t, "layer3.extreme")
	f.put(t, dot1qVLANStaticUntaggedPorts, "100", bitmap(0))
	q := Request{Action: PortPVID, Interface: 42, VLAN: 100}
	checkSet(t, f.plan(t, q), 0, 0, dot1qPvid, "8", unsigned(100))
	q.Action = TagVLAN
	d := f.plan(t, q)
	checkSet(t, d, 0, 0, dot1qVLANStaticEgressPorts, "100", bitmap(0x81))
	f.put(t, dot1qVLANStaticEgressPorts, "100", bitmap(0x83))
	if _, err := d.Recheck(t.Context(), f); !errors.Is(err, ErrConflict) {
		t.Fatal("stale bitmap accepted", err)
	}
	q.Action = UntagVLAN
	checkSet(t, f.plan(t, q), 0, 0, dot1qVLANStaticEgressPorts, "100", bitmap(0x82))
	q.Action = PortPVID
	if _, err := f.build(t, q); !errors.Is(err, ErrConflict) {
		t.Fatal("tagged PVID accepted", err)
	}
	q.Action = PortVLAN
	d = f.plan(t, q)
	checkSet(t, d, 0, 0, dot1qVLANStaticEgressPorts, "100", bitmap(0x82))
	final := d.Final()
	if len(final) != 3 || !equal(final[1].After, bitmap(0x83)) || !equal(final[2].After, bitmap(1)) {
		t.Fatal("temporary removal incorrectly treated as final state", final)
	}
	checkSet(t, d, 1, 0, dot1qPvid, "8", unsigned(100))
	f.put(t, dot1qVLANStaticUntaggedPorts, "100", bitmap(1))
	q.Action = UntagVLAN
	if _, err := f.build(t, q); !errors.Is(err, ErrConflict) {
		t.Fatal("native port removal allowed", err)
	}
}

func TestExtremeStack(t *testing.T) {
	f := newFixture("layer3.extreme")
	f.put(t, extremeVLANEncapsIfTag, "61", integer(100))
	f.put(t, extremeVLANEncapsIfTag, "62", integer(10))
	f.put(t, ifStackStatus, "71.61", integer(1))
	f.put(t, ifStackStatus, "72.62", integer(1))
	f.put(t, ifStackStatus, "72.42", integer(1))
	f.put(t, ifStackStatus, "62.42", integer(1))
	d := f.plan(t, Request{Action: PortPVID, Interface: 42, VLAN: 100})
	checkSet(t, d, 0, 0, ifStackStatus, "72.42", integer(6))
	checkSet(t, d, 1, 0, ifStackStatus, "71.42", integer(4))
	d = f.plan(t, Request{Action: PortVLAN, Interface: 42, VLAN: 100})
	checkSet(t, d, 0, 0, ifStackStatus, "62.42", integer(6))
	checkSet(t, d, 1, 0, ifStackStatus, "72.42", integer(6))
	checkSet(t, d, 2, 0, ifStackStatus, "71.42", integer(4))
	d = f.plan(t, Request{Action: TagVLAN, Interface: 42, VLAN: 100})
	checkSet(t, d, 0, 0, ifStackStatus, "61.42", integer(4))
	d = f.plan(t, Request{Action: UntagVLAN, Interface: 42, VLAN: 10})
	checkSet(t, d, 0, 0, ifStackStatus, "62.42", integer(6))
	f.put(t, ifStackStatus, "73.61", integer(1))
	if _, err := f.build(t, Request{Action: PortVLAN, Interface: 42, VLAN: 100}); !errors.Is(err, ErrConflict) {
		t.Fatal("ambiguous VLAN allowed", err)
	}
}

func TestFoundry(t *testing.T) {
	f := newFixture("layer3.foundry")
	f.put(t, snVLANByPortCfgVLANID, "100", integer(100))
	f.put(t, snVLANByPortMemberTagMode, "10.42", integer(2))
	f.put(t, snVLANByPortMemberRowStatus, "10.42", integer(2))
	f.put(t, snVLANByPortMemberTagMode, "100.42", integer(1))
	f.put(t, snVLANByPortMemberRowStatus, "100.42", integer(2))
	d := f.plan(t, Request{Action: PortVLAN, Interface: 42, VLAN: 100})
	checkSet(t, d, 0, 0, snVLANByPortMemberRowStatus, "100.42", integer(3))
	checkSet(t, d, 1, 0, snVLANByPortMemberRowStatus, "10.42", integer(3))
	checkSet(t, d, 2, 0, snVLANByPortMemberRowStatus, "100.42", integer(4))
	checkSet(t, d, 2, 1, snVLANByPortMemberTagMode, "100.42", integer(2))
	if d.Steps[2][1].Before.Kind != model.Missing || d.Steps[2][0].After.Int != 2 {
		t.Fatal(d.Steps)
	}
}
