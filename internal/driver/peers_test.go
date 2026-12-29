package driver

import (
	"encoding/json"
	"maps"
	"net/netip"
	"os"
	"testing"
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
	c := vendorPortsClient(t, "layer3.cisco", nil,
		capRecord{"isis_adj", "1.2.1", capBytes(192, 0, 2, 1)},
		capRecord{"isis_adj", "1.2.2", capBytes(32, 1, 13, 184, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1)},
		capRecord{"isis_adj", "1.2.3", capText("bad")},
		capRecord{"c_eigrp_peers", "1.2.3", capBytes(192, 0, 2, 2)},
		capRecord{"c_eigrp_peers", "1.2.4", capText("2001:db8::a")},
		capRecord{"c_eigrp_peers", "1.2.5", capText("192.0.2.3")},
		capRecord{"c_eigrp_peers", "1.2.6", capText("192.0.2.4")},
		capRecord{"c_eigrp_peer_types", "1.2.3", capUint(1)},
		capRecord{"c_eigrp_peer_types", "1.2.4", capUint(2)},
		capRecord{"c_eigrp_peer_types", "1.2.5", capUint(1)})
	for key, want := range map[string]map[Index]string{"isis_peers": ref.ISIS, "eigrp_peers": ref.EIGRP} {
		v, err := c.RoutingPeers(t.Context(), key == "eigrp_peers")
		for k, v := range want {
			want[k] = netip.MustParseAddr(v).String()
		}
		actual := map[Index]string{}
		for k, x := range v.Data {
			actual[k] = x.String()
		}
		if err != nil || v.Completion != Complete || !maps.Equal(actual, want) {
			t.Errorf("%s: %v want %v (%v)", key, actual, want, err)
		}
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
