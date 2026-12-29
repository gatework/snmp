package driver

import (
	"encoding/json"
	"os"
	"testing"
)

func TestRecordedWirelessAddresses(t *testing.T) {
	blob, err := os.ReadFile("../../testdata/arp.json")
	if err != nil {
		t.Fatal(err)
	}
	var golden map[string]map[string]map[Index]string
	if err = json.Unmarshal(blob, &golden); err != nil {
		t.Fatal(err)
	}
	const station Index = "0.1.2.3.4.5"
	const ap Index = "0.1.2.3.4.6"
	ip := func(n byte) Value { return Value{Kind: Address, Bytes: []byte{192, 0, 2, n}} }
	mac := func(n byte) Value { return Value{Kind: Octets, Bytes: []byte{0, 1, 2, 3, 4, n}} }
	mobile := func(sym Symbol) []capRecord {
		return []capRecord{{sym, station, ip(3)}, {sym, ap, Value{Kind: Address, Bytes: make([]byte, 4)}}}
	}
	for class, records := range map[string][]capRecord{
		"layer2.trapeze":   mobile("trapeze_sta_ip"),
		"layer2.nwss2300":  mobile("nwss2300_sta_ip"),
		"airespace":        append(mobile("airespace_sta_ip"), capRecord{"airespace_ap_ethermac", ap, mac(7)}, capRecord{"airespace_ap_ip", ap, ip(8)}),
		"layer3.aruba":     {{"aruba_user_bssid", station + ".192.0.2.3", mac(5)}, {"aruba_ap_ip", ap, ip(8)}},
		"layer2.aerohive":  {{"ah_c_ip", "7." + station, ip(3)}, {"ah_c_txrate", "7." + station, capUint(54)}},
		"layer3.ciscofwsm": {{"n2p_paddr", "7.1.4.192.0.2.3", mac(5)}},
		"layer3.netscreen": {{"ns_at_paddr", "7", mac(5)}, {"nsIpArpIp", "7", ip(3)}},
		"layer3.sonic":     {{"at_paddr", "7.192.0.2.3", mac(5)}},
	} {
		t.Run(class, func(t *testing.T) {
			c := vendorPortsClient(t, class, nil, records...)
			if len(golden[class]) == 0 {
				t.Fatal("no reference values")
			}
			if controllerColumns(c.Profile().Driver).client == "" {
				return
			}
			rows, e := c.WirelessAddresses(t.Context())
			if e != nil || len(rows.Data) != len(golden[class]["at_netaddr"]) {
				t.Fatal(rows, e)
			}
			for _, row := range rows.Data {
				if len(row.MAC.Value) != 6 || !row.Address.Value.IsValid() {
					t.Error(row)
				}
			}
		})
	}
}
