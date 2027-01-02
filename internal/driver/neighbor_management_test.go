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
