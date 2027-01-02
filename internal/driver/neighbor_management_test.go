package driver

import (
	"errors"
	"testing"
)

func TestSONiCManagementKey(t *testing.T) {
	const alternate = "62.1.1.1.4.192.0.2.2"
	for _, tc := range []struct {
		name    string
		more    []capRecord
		partial bool
		want    string
	}{
		{"unique", nil, false, "192.0.2.2"},
		{"two chassis", []capRecord{{lldpRemChassisID, "1.1.1", capText("second")}}, false, ""},
		{"two times", []capRecord{{lldpRemManAddrIfSubtype, "33.1.1.1.4.192.0.2.3", capUint(2)}}, false, ""},
		{"exact wins", []capRecord{{lldpRemManAddrIfSubtype, "0.1.1.1.4.192.0.2.4", capUint(2)}}, false, "192.0.2.4"},
		{"partial", nil, true, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rows := append([]capRecord{{lldpRemChassisID, "0.1.1", capText("first")}, {lldpRemManAddrIfSubtype, alternate, capUint(2)}}, tc.more...)
			coverage := map[Symbol]Completion{}
			if tc.partial {
				coverage[lldpRemManAddrIfSubtype] = Partial
			}
			c := capClient(t, "", coverage, rows...)
			c.profile.Store(&Profile{Driver: "layer3.sonic"})
			got, err := c.Neighbors(t.Context())
			if (err != nil) != tc.partial || tc.partial && !errors.Is(err, ErrIncomplete) || len(got.Data) == 0 {
				t.Fatal(got, err)
			}
			n := got.Data[0]
			if n.ManagementInferred != (tc.name == "unique") || n.ManagementInferred && n.ManagementKey != "62.1.1" || n.Key != "0.1.1" {
				t.Fatal(n)
			}
			ips := n.ManagementAddresses
			if tc.want == "" && len(ips) > 0 || tc.want != "" && (len(ips) != 1 || ips[0].String() != tc.want) {
				t.Fatal(n)
			}
		})
	}
}

func TestMerakiCDPOnly(t *testing.T) {
	c := capClient(t, "", nil, capRecord{cdpCacheDeviceID, "3.2", capText("edge01")})
	c.profile.Store(&Profile{Driver: "layer3.meraki"})
	got, err := c.Neighbors(t.Context())
	if err != nil || len(got.Data) != 1 || got.Data[0].Name.Value != "edge01" || len(got.Data[0].ManagementMACs) > 0 {
		t.Fatal(got, err)
	}
}

func TestManagementAddressEvidence(t *testing.T) {
	c := capClient(t, "", nil, capRecord{lldpRemChassisID, "0.1.1", capText("chassis")},
		capRecord{lldpRemManAddrIfSubtype, "0.1.1.6.6.2.0.0.0.0.1", capUint(99)},
		capRecord{lldpRemManAddrIfSubtype, "2.1.1.1.4.192.0.2.2", capUint(1)},
		capRecord{lldpRemManAddrIfSubtype, "0.1.1.1.4.192.0.2.3", capUint(2)})
	got, err := c.Neighbors(t.Context())
	if !errors.Is(err, ErrMalformed) || got.Completion != Partial || len(got.Data) != 1 {
		t.Fatal(got, err)
	}
	n := got.Data[0]
	if len(n.ManagementMACs) > 0 || len(n.ManagementAddresses) != 1 || n.ManagementAddresses[0].String() != "192.0.2.3" || n.ManagementInferred {
		t.Fatal(n)
	}
}

func TestLLDPRejectsShortIPv4(t *testing.T) {
	for _, key := range []Index{"0.1.1.1.3.192.0.2", "62.1.1.1.3.192.0.2"} {
		c := capClient(t, "", nil, capRecord{lldpRemChassisID, "0.1.1", capText("chassis")}, capRecord{lldpRemManAddrIfSubtype, key, capUint(2)})
		c.profile.Store(&Profile{Driver: "layer3.sonic"})
		rows, err := c.Neighbors(t.Context())
		if !errors.Is(err, ErrMalformed) || rows.Completion != Partial || len(rows.Data) != 1 || len(rows.Data[0].ManagementAddresses) > 0 {
			t.Error(rows, err)
		}
	}
}

func TestSONiCManagementRequiresChassisID(t *testing.T) {
	for _, size := range []int{0, 1, 255, 256} {
		c := capClient(t, "", nil,
			capRecord{lldpRemChassisID, "0.1.1", capBytes(make([]byte, size)...)},
			capRecord{lldpRemManAddrIfSubtype, "62.1.1.1.4.192.0.2.2", capUint(2)})
		c.profile.Store(&Profile{Driver: "layer3.sonic"})
		rows, err := c.Neighbors(t.Context(), LLDP)
		if len(rows.Data) != 1 {
			t.Fatalf("size %d: %+v %v", size, rows, err)
		}
		n := rows.Data[0]
		if size == 0 || size == 256 {
			if !errors.Is(err, ErrMalformed) || rows.Completion != Partial || n.ChassisID.State != Invalid ||
				n.ManagementInferred || n.ManagementKey != "" || len(n.ManagementAddresses) != 0 {
				t.Errorf("size %d: %+v %v", size, n, err)
			}
		} else if err != nil || rows.Completion != Complete || n.ChassisID.State != Present ||
			len(n.ChassisID.Value) != size || !n.ManagementInferred || len(n.ManagementAddresses) != 1 {
			t.Errorf("size %d: %+v %v", size, n, err)
		}
	}
}

func TestLLDPPortIdentityUsesRawText(t *testing.T) {
	for _, tc := range []struct {
		local, source Symbol
		localValue    string
		want          IfIndex
	}{
		{lldpLocPortID, ifName, "GE 1", 2},
		{lldpLocPortID, ifDescr, "GE 1", 2},
		{lldpLocPortDesc, ifAlias, "GE 1", 2},
		{lldpLocPortDesc, ifDescr, "GE\t1", 9},
		{lldpLocPortID, ifName, "GE\t1", 9},
	} {
		c := capClient(t, "", nil, capRecord{lldpRemChassisID, "0.2.1", capText("chassis")},
			capRecord{tc.local, "2", capText(tc.localValue)}, capRecord{tc.source, "9", capText("GE\t1")})
		rows, err := c.Neighbors(t.Context(), LLDP)
		if err != nil || rows.Completion != Complete || len(rows.Data) != 1 {
			t.Fatal(rows, err)
		}
		n := rows.Data[0]
		source := tc.source
		if tc.want == 2 {
			source = lldpRemChassisID
		}
		if n.Interface.State != Present || n.Interface.Value != tc.want || n.Inferred != (tc.want == 2) || n.InterfaceSource != source {
			t.Errorf("%+v: %+v", tc, n)
		}
	}
}

func TestLLDPv2InvalidIdentifiersKeepNeighbor(t *testing.T) {
	c := capClient(t, "", nil,
		capRecord{lldpV2RemChassisID, "0.7.2.1", capBytes()},
		capRecord{lldpV2RemPortID, "0.7.2.1", capBytes(make([]byte, 256)...)},
		capRecord{lldpV2RemSysName, "0.7.2.1", capText("peer")})
	rows, err := c.Neighbors(t.Context(), LLDP)
	if !errors.Is(err, ErrMalformed) || rows.Completion != Partial || len(rows.Data) != 1 {
		t.Fatal(rows, err)
	}
	n := rows.Data[0]
	if n.ChassisID.State != Invalid || n.PortID.State != Invalid || n.Name.Value != "peer" || n.Interface.Value != 7 {
		t.Fatal(n)
	}
}
