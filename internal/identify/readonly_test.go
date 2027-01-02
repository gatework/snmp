package identify

import (
	"slices"
	"testing"

	"github.com/gatework/snmp/internal/model"
)

func TestProductReadRules(t *testing.T) {
	for _, tc := range []struct {
		oid, description, driver string
	}{
		{"14988.2", "CSS106-1G-4P-1S SwOS 2.16", "layer2.mikrotikswos"},
		{"14988.2", "CSS326-24G-2S+ SwOS v2.16", "layer2.mikrotikswos"},
		{"14988.2", "CSS610-8P-2S+ SwOS v2.18", "layer2.mikrotikswos"},
		{"6889.1.45.1", "Avaya Inc., G450 Media Gateway SW Version 1.2", "layer3.avayagateway"},
		{"2356.16.8.2", "switch", "layer3.lancomsx"},
		{"2356.14.8.9", "switch", "layer3.lancomsx"},
		{"41916.3.2.2", "Cisco SD-WAN", "layer7.viptela"},
		{"14823.1.2.44", "AOS-10 Version 10.6.0.1", "layer3.arubainstant"},
		{"14823.1.2.44", "ArubaOS Version 10.6.0.1", "layer3.arubainstant"},
	} {
		t.Run(tc.description, func(t *testing.T) {
			for _, mask := range []uint8{0, 2, 6, 72} {
				id := Identity{ObjectID: model.OID("1.3.6.1.4.1." + tc.oid), Description: tc.description, Services: mask}
				read, err := MatchRead(id, Evidence{})
				if err != nil || read.Driver != tc.driver || !slices.Contains(Drivers(), read.Driver) {
					t.Fatalf("read %#v = %v %v", id, read, err)
				}
				if native, _ := Match(id); native.Driver == tc.driver {
					t.Fatalf("read rule leaked into native selection for %v", id)
				}
			}
		})
	}
}

func TestProductReadBoundaries(t *testing.T) {
	for _, tc := range []struct{ oid, description, want string }{
		{"14988.2", "CSS900 SwOS v9", "layer3.mikrotik"},
		{"14988.2.1", "CSS326-24G-2S+ SwOS 2.1", "layer3.mikrotik"},
		{"14988.2", "RouterOS CCR2004 7.13.5", "layer3.mikrotik"},
		{"6889.1.45.1", "Avaya phone", "standard"},
		{"2356.14.80.1", "switch", "layer3.lancom"},
		{"41916.3.2.2", "Juniper Networks", "standard"},
		{"14823.1.2.3", "ArubaOS Version 6.3", "layer3.aruba"},
		{"14823.1.3.3", "AOS-10 Version 10.6", "layer3.aruba"},
		{"14823.1.2.3", "AOS-8 Version 8.11", "layer3.arubainstant"},
		{"2636.1", "", "layer3.juniper"},
		{"664.1", "", "layer2.adtran"},
		{"9303.1", "", "layer3.packetfront"},
	} {
		id := Identity{ObjectID: model.OID("1.3.6.1.4.1." + tc.oid), Description: tc.description}
		if p, err := MatchRead(id, Evidence{}); err != nil || p.Driver != tc.want {
			t.Errorf("%v got %v %v, want %s", id, p, err, tc.want)
		}
	}
}
