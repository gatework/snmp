package driver

import (
	"encoding/json"
	"os"
	"testing"
)

func TestServiceGolden(t *testing.T) {
	data, e := os.ReadFile("../../testdata/services.json")
	if e != nil {
		t.Fatal(e)
	}
	var want map[string]struct {
		Bindings map[Index]map[string]any
		Complete int
	}
	if e = json.Unmarshal(data, &want); e != nil {
		t.Fatal(e)
	}
	clients := map[string]*Client{
		"Nexus": vrfClient(t, "layer3.nexus", "", nil, capRecord{cnvoVNetVLAN, "1.102", capUint(22)}, capRecord{cnvoVNetVNIType, "1.102", capUint(2)}, capRecord{cnvoVNetVLAN, "1.103", capUint(23)}, capRecord{cnvoVNetVNIType, "1.103", capUint(1)}),
		"VOSS": vendorPortsClient(t, "layer3.voss", nil,
			capRecord{"rc_vlan_isid", "10", capUint(101)},
			capRecord{"rc_isid_if_type", "3.101", capUint(1)}, capRecord{"rc_isid_if_type", "50.102", capUint(1)}, capRecord{"rc_isid_if_type", "8.201", capUint(1)},
			capRecord{"rc_isid_if_vlan", "3.101", capUint(10)},
			capRecord{"rc_isid_if_cvid", "50.102", capUint(22)}, capRecord{"rc_isid_if_cvid", "8.201", capUint(4095)},
			capRecord{"rc_mlt_index", "1", capUint(50)}, capRecord{"rc_mlt_ports", "1", Value{Kind: Octets, Bytes: []byte{0x68}}},
			capRecord{"i_index", "1", capUint(1)}, capRecord{"i_index", "2", capUint(2)}, capRecord{"i_index", "3", capUint(3)}),
	}
	for name, c := range clients {
		expected := want[name]
		s, err := c.ServiceBindings(t.Context())
		if err != nil || len(s.Data) != len(expected.Bindings) {
			t.Fatal(name, s, err)
		}
	}
}
