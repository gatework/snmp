package driver

import (
	"errors"
	"testing"
)

func TestPortPVID(t *testing.T) {
	t.Parallel()
	f := newSwitchFixture(t, "")
	f.put(t, dot1dBasePortIfIndex, "3", capUint(9))
	f.put(t, dot1qPvid, "3", capUint(123))
	got, err := f.client(t).PVID(t.Context(), 9)
	if err != nil || got.Data.PVID.Value != 123 || got.Data.Source != dot1qPvid || got.Data.Index != "3" || got.Data.Interface != 9 {
		t.Fatal(got, err)
	}
	f.put(t, dot1dBasePortIfIndex, "4", capUint(9))
	got, err = f.client(t).PVID(t.Context(), 9)
	if !errors.Is(err, ErrMalformed) || got.Data.PVID.State == Present {
		t.Fatal(got, err)
	}
}

func TestRapidMemberships(t *testing.T) {
	t.Parallel()
	f := newSwitchFixture(t, "layer3.voss", dot1qVLANCurrentEgressPorts, dot1qVLANStaticEgressPorts, dot1dBasePortIfIndex, dot1qPvid, rapidUntagDefault, rapidType)
	f.put(t, rapidVLANMembers, "12", capBytes(0x40, 0x80))
	f.put(t, rapidVLANMembers, "13", capBytes(0x40, 0x80))
	f.put(t, rapidPVID, "1", capUint(12))
	f.put(t, rapidPVID, "8", capUint(12))
	f.put(t, rapidTag, "1", capUint(3))
	f.put(t, rapidTag, "8", capUint(4))
	got, err := f.client(t).Memberships(t.Context())
	if err != nil || len(got.Data) != 4 || got.Data[0].Interface.Value != 1 || got.Data[1].Interface.Value != 8 || got.Data[0].Untagged.Value || !got.Data[1].Untagged.Value || !got.Data[2].Untagged.Value || got.Data[3].Untagged.Value {
		t.Fatal(got, err)
	}
	p, err := f.client(t).PVID(t.Context(), 8)
	if err != nil || p.Data.PVID.Value != 12 || p.Data.Source != rapidPVID {
		t.Fatal(p, err)
	}
	f.tables[switchRoot(t, dot1qVLANCurrentEgressPorts)] = Partial
	got, err = f.client(t).Memberships(t.Context())
	if !errors.Is(err, ErrIncomplete) || len(got.Data) != 0 {
		t.Fatal(got, err)
	}
}

func TestExtremeMemberships(t *testing.T) {
	t.Parallel()
	f := newSwitchFixture(t, "layer3.extreme", dot1qVLANCurrentEgressPorts, dot1qVLANStaticEgressPorts, dot1dBasePortIfIndex, dot1qPvid)
	f.put(t, ifIndex, "1001", capUint(1001))
	f.put(t, ifIndex, "1002", capUint(1002))
	f.put(t, extremeVLANID, "1000008", capUint(21))
	f.put(t, extremeUntagged, "1000008.1", capBytes(0x80))
	f.put(t, extremeTagged, "1000008.1", capBytes(0x40))
	got, err := f.client(t).Memberships(t.Context())
	if err != nil || len(got.Data) != 2 || got.Data[0].Interface.Value != 1001 || got.Data[1].Interface.Value != 1002 || got.Data[0].VLAN != 21 || !got.Data[0].Untagged.Value || got.Data[1].Untagged.Value {
		t.Fatal(got, err)
	}
	p, err := f.client(t).PVID(t.Context(), 1001)
	if err != nil || p.Data.PVID.Value != 21 || p.Data.Source != extremeUntagged || !p.Data.Inferred {
		t.Fatal(p, err)
	}
	f.put(t, extremeVLANID, "1000009", capUint(22))
	f.put(t, extremeUntagged, "1000009.1", capBytes(0x80))
	p, err = f.client(t).PVID(t.Context(), 1001)
	if !errors.Is(err, ErrMalformed) || p.Data.PVID.State != Invalid {
		t.Fatal(p, err)
	}
}

func TestSONiCTextPortList(t *testing.T) {
	t.Parallel()
	f := newSwitchFixture(t, "layer3.sonic", dot1dBasePortIfIndex, dot1qPvid, dot1qVLANCurrentUntaggedPorts)
	f.put(t, dot1qVLANCurrentEgressPorts, "0.220", capText("ff ff f8 80 00"))
	got, err := f.client(t).Memberships(t.Context())
	if !errors.Is(err, ErrMalformed) || len(got.Data) != 0 {
		t.Fatal(got, err)
	}
}

func TestExtremeVLANMappingRequired(t *testing.T) {
	t.Parallel()
	for _, vlan := range []uint64{0, 4095} {
		f := newSwitchFixture(t, "layer3.extreme", qBridgeFDB, extremeVLANID, extremeEXOSStatus, dot1qPvid, extremeTagged)
		f.put(t, extremeEXOSFDB, platformMAC+".1000008", capUint(1001))
		f.put(t, dot1dBasePortIfIndex, "3", capUint(1001))
		f.put(t, extremeUntagged, "1000008.1", capBytes(0x80))
		f.put(t, ifIndex, "1001", capUint(1001))
		want := ErrIncomplete
		if vlan != 0 {
			f.put(t, extremeVLANID, "1000008", capUint(vlan))
			want = ErrMalformed
		}
		got, err := f.client(t).Forwarding(t.Context())
		if !errors.Is(err, want) || got.Completion != Partial || len(got.Data) != 1 || got.Data[0].Interface.Value != 1001 || got.Data[0].VLANs.Len() != 0 {
			t.Fatal(got, err)
		}
		p, err := f.client(t).PVID(t.Context(), 1001)
		if !errors.Is(err, want) || p.Completion != Partial || p.Data.PVID.State == Present {
			t.Fatal(p, err)
		}
	}
}

func TestPVIDSourceBoundary(t *testing.T) {
	t.Parallel()
	f := newSwitchFixture(t, "layer3.voss")
	f.put(t, rapidPVID, "9", capUint(111))
	f.put(t, dot1dBasePortIfIndex, "1", capUint(9))
	f.put(t, dot1qPvid, "2", capUint(222))
	got, err := f.client(t).PVID(t.Context(), 9)
	if err != nil || got.Data.PVID.State != Absent || got.Data.Source != dot1qPvid {
		t.Fatal(got, err)
	}
	f.tables[switchRoot(t, dot1qPvid)] = Partial
	got, err = f.client(t).PVID(t.Context(), 9)
	if !errors.Is(err, ErrIncomplete) || got.Data.PVID.State != Unknown || got.Data.Source != dot1qPvid {
		t.Fatal(got, err)
	}
	f.tables[switchRoot(t, dot1qPvid)] = Unsupported
	got, err = f.client(t).PVID(t.Context(), 9)
	if err != nil || got.Data.PVID.Value != 111 || got.Data.Source != rapidPVID {
		t.Fatal(got, err)
	}
}

func TestSONiCZeroIngress(t *testing.T) {
	t.Parallel()
	f := newSwitchFixture(t, "layer3.sonic")
	f.put(t, dot1dBasePortIfIndex, "0", capUint(1))
	f.put(t, dot1dBasePortIfIndex, "1", capUint(2))
	f.put(t, dot1qPvid, "0", capUint(220))
	f.put(t, dot1qPvid, "1", capUint(0))
	f.put(t, dot1qVLANCurrentEgressPorts, "0.220", capBytes(128))
	f.put(t, dot1qVLANCurrentUntaggedPorts, "0.220", capBytes(128))
	got, err := f.client(t).Memberships(t.Context())
	if err != nil || len(got.Data) != 1 || got.Data[0].PVID.State != Unknown {
		t.Fatal(got, err)
	}
	p, err := f.client(t).PVID(t.Context(), 2)
	if err != nil || p.Data.PVID.State != Unknown {
		t.Fatal(p, err)
	}
	f.id = ""
	if _, err = f.client(t).Memberships(t.Context()); !errors.Is(err, ErrMalformed) {
		t.Fatal(err)
	}
}

func TestRapidNativeTagging(t *testing.T) {
	t.Parallel()
	f := newSwitchFixture(t, "rapidcity", rapidType)
	f.put(t, rapidVLANMembers, "10", capBytes(0x78))
	for _, k := range []Index{"1", "2", "3", "4"} {
		f.put(t, rapidPVID, k, capUint(10))
	}
	f.put(t, rapidTag, "1", capUint(1))
	f.put(t, rapidUntagDefault, "1", capUint(1))
	f.put(t, rapidTag, "2", capUint(1))
	f.put(t, rapidUntagDefault, "2", capUint(2))
	f.put(t, rapidTag, "3", capUint(2))
	f.put(t, rapidType, "4", capUint(1))
	got, err := f.client(t).Memberships(t.Context())
	if err != nil || len(got.Data) != 4 {
		t.Fatal(got, err)
	}
	for i, want := range []bool{true, false, true, true} {
		if got.Data[i].Untagged != (Field[bool]{State: Present, Value: want}) {
			t.Fatal(got, err)
		}
	}
	// A missing row of a partial tagging table cannot defer to port type.
	f.tables[switchRoot(t, rapidTag)] = Partial
	got, err = f.client(t).Memberships(t.Context())
	if !errors.Is(err, ErrIncomplete) || len(got.Data) != 4 || got.Data[3].Untagged.State != Unknown {
		t.Fatal(got, err)
	}
}

func TestExtremeTagConflict(t *testing.T) {
	t.Parallel()
	f := newSwitchFixture(t, "layer3.extreme", dot1qVLANCurrentEgressPorts, dot1qVLANStaticEgressPorts, dot1qPvid)
	f.put(t, ifIndex, "1001", capUint(1001))
	f.put(t, extremeVLANID, "1000008", capUint(22))
	f.put(t, extremeUntagged, "1000008.1", capBytes(0x80))
	f.put(t, extremeTagged, "1000008.1", capBytes(0x80))
	got, err := f.client(t).Memberships(t.Context())
	if !errors.Is(err, ErrMalformed) || len(got.Data) != 1 || got.Data[0].Untagged.State != Invalid {
		t.Fatal(got, err)
	}
	p, err := f.client(t).PVID(t.Context(), 1001)
	if !errors.Is(err, ErrMalformed) || p.Data.PVID.State == Present {
		t.Fatal(p, err)
	}
}

func TestComponentPVID(t *testing.T) {
	t.Parallel()
	f := newSwitchFixture(t, "layer3.arubacx")
	f.put(t, ieeePVID, "2.5", capUint(300))
	f.put(t, ieeePortInterface, "2.5", capUint(42))
	got, err := f.client(t).PVID(t.Context(), 42)
	if err != nil || got.Data.PVID.Value != 300 || got.Data.Index != "2.5" || got.Data.Source != ieeePVID {
		t.Fatal(got, err)
	}
	f.put(t, ieeePortInterface, "3.5", capUint(42))
	got, err = f.client(t).PVID(t.Context(), 42)
	if !errors.Is(err, ErrMalformed) || got.Data.PVID.State != Invalid {
		t.Fatal(got, err)
	}
}

func TestLocalVLANIndex(t *testing.T) {
	t.Parallel()
	const maximum = 4294967295
	for _, tc := range []struct {
		platform                                             string
		database, name, status, egress, untagged, port, pvid Symbol
		current, static, iface                               Index
	}{
		{"", dot1qVLANFdbID, dot1qVLANStaticName, dot1qVLANStatus, dot1qVLANCurrentEgressPorts, dot1qVLANCurrentUntaggedPorts, dot1dBasePortIfIndex, dot1qPvid, "0.4294967295", "4294967295", "2"},
		{"layer3.arubacx", ieeeDatabase, ieeeVLANName, ieeeVLANStatus, ieeeEgress, ieeeUntagged, ieeePortInterface, ieeePVID, "0.1.4294967295", "1.4294967295", "1.2"},
	} {
		f := newSwitchFixture(t, tc.platform, tc.status)
		f.put(t, tc.database, tc.current, capUint(3))
		f.put(t, tc.name, tc.static, capText("local"))
		f.put(t, tc.egress, tc.current, capBytes(0x40))
		f.put(t, tc.untagged, tc.current, capBytes(0x40))
		f.put(t, tc.port, tc.iface, capUint(42))
		f.put(t, tc.pvid, tc.iface, capUint(maximum))
		c := f.client(t)
		vlans, err := c.VLANs(t.Context())
		if err != nil || len(vlans.Data) != 1 || vlans.Data[0].Index != maximum {
			t.Fatal(vlans, err)
		}
		members, err := c.Memberships(t.Context())
		if err != nil || len(members.Data) != 1 || members.Data[0].VLAN != maximum || members.Data[0].PVID.Value != maximum {
			t.Fatal(members, err)
		}
		pvid, err := c.PVID(t.Context(), 42)
		if err != nil || pvid.Data.PVID.Value != maximum {
			t.Fatal(pvid, err)
		}
	}
	// FDB ID zero is valid and independent of the VLAN index.
	db, err := FDBVLANs(map[Index]uint32{"0.4294967295": 0})
	if err != nil || len(db[0]) != 1 || db[0][0] != maximum {
		t.Fatal(db, err)
	}
	for _, v := range []uint32{0, 4095} {
		key := numberKey(v)
		if _, err := FDBVLANs(map[Index]uint32{"0." + key: 3}); !errors.Is(err, ErrMalformed) {
			t.Fatal(v, err)
		}
		if field := decodeIngress(dot1qPvid, Field[Value]{State: Present, Value: capUint(uint64(v))}, false); field.State != Invalid {
			t.Fatal(field)
		}
	}
	if field := decodeIngress(rapidPVID, Field[Value]{State: Present, Value: capUint(maximum)}, false); field.State != Invalid {
		t.Fatal(field)
	}
}

func TestStaticVLANIndex(t *testing.T) {
	t.Parallel()
	f := newSwitchFixture(t, "", dot1qVLANFdbID)
	f.put(t, dot1qVLANStaticName, "4294967295", capText("local"))
	got, err := f.client(t).VLANs(t.Context())
	if err != nil || len(got.Data) != 1 || got.Data[0].Index != 4294967295 {
		t.Fatal(got, err)
	}
	f.put(t, dot1qVLANStaticName, "4095", capText("reserved"))
	got, err = f.client(t).VLANs(t.Context())
	if !errors.Is(err, ErrMalformed) || len(got.Data) != 1 || got.Data[0].Index != 4294967295 {
		t.Fatal(got, err)
	}
}
