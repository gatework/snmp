package identify

import (
	"encoding/json"
	"errors"
	"os"
	"testing"

	"github.com/gatework/snmp/internal/model"
)

func TestMatchRead(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		product string
		descr   string
		mask    uint8
		driver  string
		rule    string
	}{
		{"sparse", "25053.3.1.10.1", "", 0, "layer3.ruckuscontroller", "ruckus-controller"},
		{"canonical PEN", "02011.11.12", "undef", 0, "layer3.huawei", "enterprise"},
		{"wrong mask", "2636.1", "", 2, "layer3.juniper", "enterprise"},
		{"AP", "12356.120.1", "", 0, "layer2.fortiap", "fortiap"},
		{"firewall", "12356.1200", "", 0, "layer3.fortinet", "enterprise"},
		{"wired Aruba", "47196.1", "ArubaOS-CX Version 10", 6, "layer3.arubacx", "enterprise"},
		{"wired Aruba banner", "", "ArubaOS-CX Version 10", 0, "layer3.arubacx", "description"},
		{"wireless Aruba", "14823.1", "ArubaOS Version 8", 6, "layer3.aruba", ""},
		{"Alcatel controller", "6486.1", "AOS-W", 0, "layer3.aruba", "oem"},
		{"Alcatel controller with mask", "6486.1", "AOS-W Version 8.10.0.7", 6, "layer3.aruba", "oem"},
		{"Alcatel without platform", "6486.1", "", 0, "layer3.alcatellucent", "enterprise"},
		{"Alcatel unrelated banner", "6486.1", "OmniSwitch OS6860E", 6, "layer3.alcatellucent", "enterprise"},
		{"Alcatel ambiguous prefix", "6486.1", "AOS-Wired", 0, "standard", "conflict"},
		{"Alcatel CX mismatch", "6486.1", "ArubaOS-CX Version 10", 6, "standard", "conflict"},
		{"Alcatel false PEN prefix", "64860.1", "AOS-W", 6, "layer3", "generic"},
		{"unrelated AOS-W", "2011.1", "AOS-W", 0, "standard", "conflict"},
		{"L2 Cisco", "9.1", "", 2, "layer2.cisco", "enterprise"},
		{"L3 Cisco", "9.1", "", 6, "layer3.ciscoswitch", "enterprise"},
		{"cross-layer product", "9.6.1.1", "", 0, "layer2.ciscosb", ""},
		{"cross-layer model", "9.1", "C3550", 0, "layer3.c3550", ""},
		{"cross-layer model with banner", "", " Cisco NX-OS demo ", 2, "layer3.nexus", ""},
		{"banner only", "", "Arista Networks EOS", 0, "layer3.arista", "description"},
		{"banner fallback", "", "HUAWEI Versatile Routing Platform", 6, "layer3.huawei", "description"},
		{"not a banner", "", "managed by Cisco tools", 0, "standard", "generic"},
		{"unrelated word", "", "Aristarchus", 0, "standard", "generic"},
		{"unknown OID", "999999.1", "", 0, "standard", "generic"},
		{"unknown enterprise with vendor mention", "32473.1", "Cisco IOS Software, Version 15.2(7)E9", 0, "standard", "generic"},
		{"unknown L3 with vendor mention", "32473.1", "Cisco IOS Software", 6, "layer3", "generic"},
		{"without PEN prefix", "", "unknown", 2, "layer2", "generic"},
		{"conflicting vendors", "2011.1", "Cisco NX-OS", 6, "standard", "conflict"},
		{"conflicting model", "2636.1", "C3550", 6, "standard", "conflict"},
		{"conflicting banner", "9.1", "Juniper Networks", 2, "standard", "conflict"},
		{"conflicting product", "12356.120.1", "HUAWEI VRP", 0, "standard", "conflict"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			id := Identity{Description: tc.descr, Services: tc.mask}
			if tc.product != "" {
				id.ObjectID = model.OID(".1.3.6.1.4.1." + tc.product)
			}
			got, err := MatchRead(id, Evidence{})
			if err != nil || got.Driver != tc.driver || got.Rule == "" || tc.rule != "" && got.Rule != tc.rule {
				t.Fatalf("%+v => %+v, %v", id, got, err)
			}
		})
	}
}

func TestMatchReadBoundaries(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		id  Identity
		err error
	}{
		{Identity{}, model.ErrMissing},
		{Identity{Description: " \tundef\n"}, model.ErrMissing},
		{Identity{ObjectID: "1.3.6.1.4.1.2011.1", Services: 128}, model.ErrMalformed},
		{Identity{ObjectID: "not-an-oid", Description: "Arista"}, model.ErrInvalidOID},
	} {
		got, err := MatchRead(tc.id, Evidence{})
		if !errors.Is(err, tc.err) || got != (Profile{}) {
			t.Errorf("%+v => %+v, %v", tc.id, got, err)
		}
	}
	id := Identity{ObjectID: "1.3.6.1.4.1.2636.1"}
	if _, err := MatchWith(id, Evidence{}); !errors.Is(err, model.ErrMissing) {
		t.Fatalf("OID-only read extended the native decision: %v", err)
	}
	id.Services = 2
	if native, err := Match(id); err != nil || native.Driver != "layer2" {
		t.Fatalf("cross-layer read extended the native decision: %+v %v", native, err)
	}
}

func TestMatchReadRecorded(t *testing.T) {
	t.Parallel()
	var fixture struct {
		Identities []struct {
			ID                           model.OID
			Description, Expected, Extra string
			Services                     uint8
		}
	}
	raw, err := os.ReadFile("../../testdata/observations.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &fixture); err != nil || len(fixture.Identities) == 0 {
		t.Fatalf("invalid identity fixture: %v", err)
	}
	for _, row := range fixture.Identities {
		id := Identity{row.ID, row.Description, row.Services}
		got, err := MatchRead(id, Evidence{TeltonikaModel: row.Extra, SynologyVersion: row.Extra})
		if err != nil || got.Driver != row.Expected {
			t.Errorf("%+v => %+v, %v", row, got, err)
		}
	}
}

func TestMatchProduct(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		product string
		label   string
		descr   string
		mask    uint8
		driver  string
		rule    string
	}{
		{"30065.1.3011.7050.1958.128", "aristaDCS7050TX128", "Arista EOS version 4.29.1F", 6, "layer3.arista", "enterprise"},
		{"2636.1.1.1.2.63", "jnxProductNameEX4300", "Juniper Networks, kernel JUNOS 20.3R1.8", 2, "layer3.juniper", "enterprise"},
		{"674.10895.3084", "dellN3048EP-ONSwitch", "", 0, "layer3.dell", "enterprise"},
		{"02011.2.23.1000", "S5700W-S48P4X1", "VRP Version 5.170 (V200R021C00SPC100)", 0, "layer3.huawei", "enterprise"},
		{"2636.1.1.1", "jnxClassGeneral", "", 0, "layer3.juniper", "enterprise"},
		{"2011.1", "hwLocal", "", 0, "layer3.huawei", "enterprise"},
		{"12356.100.1", "fnCommon", "", 0, "layer3.fortinet", "enterprise"},
		{"9.12.3.1.9.98.9", "cevModuleCat365024TS", "", 0, "layer3.ciscoswitch", "enterprise"},
		{"11", "hp", "", 0, "layer2.hp", "enterprise"},
		{"96.100.1000", "", "", 0, "layer3.whiterabbit", "info-3329"},
		{"9.1.366", "catalyst355024", "", 0, "layer3.c3550", "product"},
		{"9.1.366", "catalyst355024", "Cisco IOS Software, Version 15.2(7)E9, RELEASE", 6, "layer3.c3550", "product"},
		{"9.1.366", "catalyst355024", "Cisco C3550", 6, "layer3.c3550", "info-2940"},
		{"9.1.563", "catalyst356024PS", "WS-C3560", 2, "layer3.c3550", "product"},
		{"9.1.3210", "ciscoC12008TD", "", 0, "layer3.c1300", "product"},
		{"9.1.3239", "ciscoC130024T4X", "", 2, "layer3.c1300", "product"},
		{"9.1.3417", "ciscoC1300X48T4X", "", 6, "layer3.c1300", "product"},
		{"9.1.2391", "ciscoC9800CLK9", "", 0, "layer3.c9800", "product"},
		{"9.1.366", "catalyst355024", "Cisco NX-OS", 6, "standard", "conflict"},
		{"9.1.366", "catalyst355024", "WS-C4000", 2, "standard", "conflict"},
		{"9.1.3239", "ciscoC130024T4X", "C3550", 6, "standard", "conflict"},
		{"9.1.3239", "ciscoC130024T4X", "Juniper", 6, "standard", "conflict"},
		{"9.1.333", "ciscoC1300", "", 0, "layer3.ciscoswitch", "enterprise"},
		{"9.1.333", "otherciscoC130024T4X", "", 0, "layer3.ciscoswitch", "enterprise"},
		{"9.1.333", "ciscoC130024T4X.2", "", 0, "layer3.ciscoswitch", "enterprise"},
		{"9.12.3.1", "ciscoC130024T4X", "", 0, "layer3.ciscoswitch", "enterprise"},
		{"9.1.366.4", "catalyst355024", "", 0, "layer3.ciscoswitch", "enterprise"},
		{"2011.1", "ciscoC130024T4X", "", 0, "layer3.huawei", "enterprise"},
	} {
		id := Identity{ObjectID: model.OID(".1.3.6.1.4.1." + tc.product), Description: tc.descr, Services: tc.mask}
		p, err := MatchProduct(id, Evidence{}, tc.label)
		if err != nil || p.Driver != tc.driver || p.Rule != tc.rule {
			t.Errorf("%+v => %+v, %v", tc, p, err)
		}
	}
}
