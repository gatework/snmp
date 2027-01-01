package driver

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"net/netip"
	"os"
	"testing"
)

const (
	isisAddr  Symbol = "ISIS-MIB::isisISAdjIPAddrAddress"
	isisType  Symbol = "ISIS-MIB::isisISAdjIPAddrType"
	eigrpAddr Symbol = "CISCO-EIGRP-MIB::cEigrpPeerAddr"
	eigrpType Symbol = "CISCO-EIGRP-MIB::cEigrpPeerAddrType"
)

func TestPeerOracle(t *testing.T) {
	var ref struct {
		ASA, Inet   map[Index]map[string]string
		BGP         map[Index][]string
		ISIS, EIGRP map[Index]string
	}
	data, err := os.ReadFile("../../testdata/peers.json")
	if err != nil {
		t.Fatal(err)
	}
	if err = json.Unmarshal(data, &ref); err != nil {
		t.Fatal(err)
	}
	c := capClient(t, "", map[Symbol]Completion{isisAddr: Complete, isisType: Complete, eigrpAddr: Complete, eigrpType: Complete},
		capRecord{isisType, "1.2.1", capUint(1)},
		capRecord{isisType, "1.2.2", capUint(2)},
		capRecord{isisType, "1.2.3", capUint(2)},
		capRecord{isisAddr, "1.2.1", capBytes(192, 0, 2, 1)},
		capRecord{isisAddr, "1.2.2", capBytes(32, 1, 13, 184, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1)},
		capRecord{isisAddr, "1.2.3", capText("bad")},
		capRecord{eigrpAddr, "1.2.3", capBytes(192, 0, 2, 2)},
		capRecord{eigrpAddr, "1.2.4", capText("2001:db8::a")},
		capRecord{eigrpAddr, "1.2.5", capText("192.0.2.3")},
		capRecord{eigrpAddr, "1.2.6", capText("192.0.2.4")},
		capRecord{eigrpType, "1.2.3", capUint(1)},
		capRecord{eigrpType, "1.2.4", capUint(2)},
		capRecord{eigrpType, "1.2.5", capUint(1)})
	c.profile.Store(&Profile{Driver: "layer3.cisco"})
	check := func(key string, want map[Index]string, read func(context.Context) (Sample[map[Index]netip.Addr], error)) {
		t.Helper()
		v, err := read(t.Context())
		for k, v := range want {
			want[k] = netip.MustParseAddr(v).String()
		}
		actual := map[Index]string{}
		for k, x := range v.Data {
			actual[k] = x.String()
		}
		if !errors.Is(err, ErrIncomplete) || v.Completion != Partial || !maps.Equal(actual, want) {
			t.Errorf("%s: %v want %v (%v)", key, actual, want, err)
		}
	}
	check("isis_peers", ref.ISIS, c.ISISPeers)
	check("eigrp_peers", ref.EIGRP, c.EIGRPPeers)
}

func TestPeerAddressEvidence(t *testing.T) {
	for _, tc := range []struct {
		name            string
		address, family Symbol
		read            func(*Client, context.Context) (Sample[map[Index]netip.Addr], error)
	}{
		{"IS-IS", isisAddr, isisType, (*Client).ISISPeers},
		{"EIGRP", eigrpAddr, eigrpType, (*Client).EIGRPPeers},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, test := range []struct {
				name               string
				address, family    Value
				addrWalk, typeWalk Completion
				want               error
			}{
				{"valid", capBytes(192, 0, 2, 2), capUint(1), Complete, Complete, nil},
				{"wrong family", capBytes(192, 0, 2, 2), capUint(2), Complete, Complete, ErrMalformed},
				{"text family mismatch", capText("2001:db8::b"), capUint(1), Complete, Complete, ErrMalformed},
				{"unknown family", capBytes(192, 0, 2, 2), capUint(0), Complete, Complete, ErrMalformed},
				{"bad address", capText("bad"), capUint(1), Complete, Complete, ErrMalformed},
				{"bad type", capBytes(192, 0, 2, 2), capText("1"), Complete, Complete, ErrMalformed},
				{"missing type", capBytes(192, 0, 2, 2), Value{}, Complete, Complete, ErrIncomplete},
				{"partial addresses", Value{}, Value{}, Partial, Complete, ErrIncomplete},
				{"partial types", capBytes(192, 0, 2, 2), Value{}, Complete, Partial, ErrIncomplete},
			} {
				t.Run(test.name, func(t *testing.T) {
					records := []capRecord{{tc.address, "1.2.1", capBytes(192, 0, 2, 1)}, {tc.family, "1.2.1", capUint(1)}}
					if test.address.Kind != 0 {
						records = append(records, capRecord{tc.address, "1.2.2", test.address})
					}
					if test.family.Kind != 0 {
						records = append(records, capRecord{tc.family, "1.2.2", test.family})
					}
					c := capClient(t, "", map[Symbol]Completion{tc.address: test.addrWalk, tc.family: test.typeWalk}, records...)
					c.profile.Store(&Profile{Driver: "layer3.cisco"})
					rows, err := tc.read(c, t.Context())
					if rows.Data["1.2.1"] != netip.MustParseAddr("192.0.2.1") {
						t.Fatal(rows, err)
					}
					if test.want == nil {
						if err != nil || rows.Completion != Complete || rows.Data["1.2.2"] != netip.MustParseAddr("192.0.2.2") {
							t.Fatal(rows, err)
						}
					} else if !errors.Is(err, test.want) || !errors.Is(err, ErrIncomplete) || rows.Completion != Partial || len(rows.Data) != 1 {
						t.Fatal(rows, err)
					}
				})
			}
		})
	}
}

func TestAddressZone(t *testing.T) {
	a, err := ParseInetAddress("3.8.192.0.2.1.0.0.0.1")
	if err != nil || a.Zone != 1 || !a.Address.Is4() {
		t.Fatal(a, err)
	}
	for _, s := range []Index{"", "1.4.192.0.2", "1.4.192.0.2.256", "2.4.192.0.2.1", "4.8.192.0.2.1.0.0.0.1", "1.4.192.0.2.1.0"} {
		if _, err := ParseInetAddress(s); err == nil {
			t.Errorf("accepted %q", s)
		}
	}
}
