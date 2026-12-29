package driver

import (
	"errors"
	"slices"
	"testing"

	"github.com/gatework/snmp/internal/schema"
)

type switchFixture struct {
	id       string
	bindings []VarBind
	tables   map[OID]Completion
}

func newSwitchFixture(t *testing.T, id string, columns ...Symbol) *switchFixture {
	t.Helper()
	f := &switchFixture{id: id, tables: make(map[OID]Completion)}
	for _, sym := range columns {
		f.tables[switchRoot(t, sym)] = Complete
	}
	return f
}

func switchRoot(t *testing.T, sym Symbol) OID {
	t.Helper()
	root, err := (schema.Catalog{}).Resolve(sym)
	if err != nil {
		t.Fatal(sym, err)
	}
	return root
}

func (f *switchFixture) put(t *testing.T, sym Symbol, idx Index, v Value) {
	t.Helper()
	oid := switchRoot(t, sym)
	if idx != "" {
		f.tables[oid] = Complete
		oid += "." + OID(idx)
	}
	f.bindings = append(f.bindings, VarBind{OID: oid, Value: v})
}

func (f *switchFixture) client(t *testing.T) *Client {
	t.Helper()
	c := observedClient(t, f.bindings, f.tables)
	if f.id != "" {
		c.profile.Store(&Profile{Driver: f.id})
	}
	return c
}

func lagFixture(t *testing.T, id string, extras ...Symbol) *switchFixture {
	t.Helper()
	cols := []Symbol{actorSystem, actorKey, partnerSystem, partnerKey, memberSystem, memberKey, dot3adAggPortAttachedAggID, ifStackStatus, ifName, ifDescr}
	return newSwitchFixture(t, id, append(cols, extras...)...)
}

func TestAggregation(t *testing.T) {
	f := lagFixture(t, "")
	actor := capBytes(0, 17, 34, 51, 68, 85)
	peer := capBytes(0, 17, 34, 51, 68, 102)
	none := capBytes(0, 0, 0, 0, 0, 0)
	for _, r := range []capRecord{
		{actorSystem, "7", actor}, {actorSystem, "30", actor}, {actorSystem, "40", actor},
		{actorKey, "30", capUint(1)}, {actorKey, "40", capUint(2)},
		{partnerSystem, "30", peer}, {partnerSystem, "40", none},
		{partnerKey, "30", capUint(3)}, {partnerKey, "40", capUint(9)},
		{dot3adAggPortAttachedAggID, "7", capUint(30)}, {dot3adAggPortAttachedAggID, "8", capUint(30)},
		{dot3adAggPortAttachedAggID, "9", capUint(40)}, {dot3adAggPortAttachedAggID, "11", capUint(50)},
		{dot3adAggPortAttachedAggID, "12", capUint(0)},
		{memberSystem, "7", peer}, {memberSystem, "8", none},
		{memberKey, "7", capUint(3)}, {memberKey, "8", capUint(4)},
	} {
		f.put(t, r.symbol, r.index, r.value)
	}
	got, err := f.client(t).Aggregation(t.Context())
	if err != nil || got.Completion != Complete || len(got.Data.Groups) != 3 {
		t.Fatal(got, err)
	}
	a, b, c := got.Data.Groups[30], got.Data.Groups[40], got.Data.Groups[50]
	if a == nil || b == nil || c == nil || !a.LACP || a.Actor.Key.Value != 1 || a.Partner.System.Value != [6]byte(peer.Bytes) || a.Partner.Key.Value != 3 || len(a.Members) != 2 || a.Members[7].Key.Value != 3 || a.Members[8].Key.State != Absent || b.LACP || b.Partner.Key.State != Absent || len(c.Members) != 1 {
		t.Fatal(a, b, c)
	}
	f.tables[switchRoot(t, actorSystem)] = Partial
	got, err = f.client(t).Aggregation(t.Context())
	if !errors.Is(err, ErrIncomplete) || got.Completion != Partial || len(got.Data.Groups) != 3 {
		t.Fatal(got, err)
	}
}

func TestNexusGroupAuthority(t *testing.T) {
	f := lagFixture(t, "layer3.nexus", ciscoMembers, selectedID, pagpGroup, vpcRole, vpcSystem, vpcPeer, vpcStatus, vpcPeerLink, vpcHostLink, vpcHostStatus)
	for _, r := range []capRecord{
		{ciscoMembers, "50", capBytes(0, 0, 0, 7, 0, 0, 0, 8)},
		{selectedID, "7", capUint(30)}, {selectedID, "9", capUint(50)}, {selectedID, "11", capUint(11)},
		{pagpGroup, "7", capUint(28)}, {pagpGroup, "10", capUint(31)},
		{dot3adAggPortAttachedAggID, "3", capUint(50)}, {dot3adAggPortAttachedAggID, "7", capUint(40)},
		{ifStackStatus, "20.4", capUint(1)}, {ifType, "20", capUint(53)}, {pagpMode, "4", capUint(2)},
		{vpcRole, "1", capUint(2)}, {vpcPeer, "1", capBytes(192, 0, 2, 2)}, {vpcStatus, "1", capUint(2)},
		{vpcSystem, "1", capBytes(0, 17, 34, 51, 68, 85)}, {vpcPeerLink, "1", capUint(100)},
		{vpcHostLink, "1.42", capUint(50)}, {vpcHostStatus, "1.42", capUint(3)},
	} {
		f.put(t, r.symbol, r.index, r.value)
	}
	c := f.client(t)
	rows, err := c.LinkGroups(t.Context())
	if err != nil || len(rows.Data) != 3 || rows.Data[0].Interface != 20 || rows.Data[1].Interface != 31 || rows.Data[2].Source != ciscoMembers || !slices.Equal(rows.Data[2].Members, []IfIndex{7, 8}) {
		t.Fatal(rows, err)
	}
	got, err := c.Aggregation(t.Context())
	g := got.Data.Groups[50]
	d := got.Data.Domains["1"]
	if err != nil || g == nil || len(g.Members) != 2 || g.MC == nil || g.MC.Group != "42" || g.MC.State.Value != 3 || d.Peer.Value.String() != "192.0.2.2" || d.Role.Value != 2 || d.PeerLink.Value != 100 || !got.Data.Groups[100].PeerLink {
		t.Fatal(g, d, err)
	}
	f.tables[switchRoot(t, ciscoMembers)] = Partial
	rows, err = f.client(t).LinkGroups(t.Context())
	if !errors.Is(err, ErrIncomplete) || rows.Completion != Partial || !slices.Equal(rows.Data[2].Members, []IfIndex{7, 8}) {
		t.Fatal(rows, err)
	}
}
