package inventory

import (
	"errors"
	"slices"
	"testing"

	"github.com/gatework/snmp/internal/catalog"
	"github.com/gatework/snmp/internal/model"
)

func TestIdentityFromSystemGroup(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		driver, suffix, desc, vendor, product, version string
	}{
		{"layer3.arista", "30065.1.3011.7050.1958.128", "Arista EOS version 4.29.1F", "arista", "DCS7050TX128", "4.29.1F"},
		{"layer3.juniper", "2636.1.1.1.2.63", "Juniper Networks, kernel JUNOS 20.3R1.8", "juniper", "EX4300", "20.3R1.8"},
		{"layer3.dell", "674.10895.3084", "", "dell", "N3048EP-ON", ""},
		{"layer3.huawei", "02011.2.23.1000", "VRP Version 5.170 (V200R021C00SPC100)", "huawei", "S5700W-S48P4X1", "V200R021C00SPC100"},
		{"layer3.c3550", "9.1.366", "Cisco IOS Software, Version 15.2(7)E9, RELEASE", "cisco", "catalyst355024", "15.2(7)E9"},
		{"layer3.c1300", "9.1.3239", "", "cisco", "C130024T4X", ""},
		{"layer3.juniper", "2636.1.1.1", "", "juniper", "", ""},
		{"layer3.huawei", "2011.1", "", "huawei", "", ""},
		{"layer3.fortinet", "12356.100.1", "", "fortinet", "", ""},
		{"layer3.cisco", "9.12.3.1.9.98.9", "", "cisco", "", ""},
		{"layer2.hp", "11", "", "hp", "", ""},
		{"layer3.aruba", "6486.1", "", "alcatel-lucent", "", ""},
		{"layer3.whiterabbit", "96.100.1000", "", "", "", ""},
		{"standard", "32473.1", "Cisco IOS Software, Version 15.2(7)E9", "", "", ""},
	} {
		t.Run(tc.driver+"/"+tc.suffix, func(t *testing.T) {
			t.Parallel()
			p := Provider{Driver: tc.driver, ObjectID: model.OID(".1.3.6.1.4.1." + tc.suffix), Description: tc.desc}
			got := p.Identity()
			if got.Vendor != tc.vendor || got.Model.Value != tc.product || got.Version.Value != tc.version ||
				(got.Model.State == model.Present) != (tc.product != "") || (got.Version.State == model.Present) != (tc.version != "") {
				t.Fatalf("%+v", got)
			}
		})
	}
}

// All series expose the same set of fake scalars. Only the assignment of
// the product family under PEN 12356 determines which version is read.
func TestFortinetSeries(t *testing.T) {
	t.Parallel()
	const driver = "layer3.fortinet"
	for _, tc := range []struct{ family, desc, versionKey, version string }{
		{"101", "", "fgSysVersion", "7.2.1"},
		{"102", "", "fmSysVersion", "7.4.3"},
		{"103", "", "fmSysVersion", "7.4.3"},
		{"106", "", "fs_version", "7.0.2"},
		{"113", "", "facSysVersion", "6.6.1"},
		{"1060", "", "", ""},
		{"", "FortiSwitch-124F", "fs_version", "7.0.2"},
		{"", "FortiGate-60F", "fgSysVersion", "7.2.1"},
		{"", "FortiGateway", "", ""},
	} {
		t.Run(tc.family+tc.desc, func(t *testing.T) {
			t.Parallel()
			p := Provider{Driver: driver, Description: tc.desc}
			if tc.family != "" {
				p.ObjectID = model.OID(".1.3.6.1.4.1.12356." + tc.family + ".1")
			}
			oid := func(key string) model.OID {
				t.Helper()
				b, ok := catalog.Lookup(driver, key)
				if !ok || !b.Readable() {
					t.Fatal(key)
				}
				return model.OID(b.OID)
			}
			r := &observation{values: map[model.OID]model.Value{
				oid("fgSysVersion"):  octets("FortiGate-60F v7.2.1,build123"),
				oid("fmSysVersion"):  octets("v7.4.3,build123"),
				oid("fs_version"):    octets("FortiSwitch-124F v7.0.2,build123"),
				oid("facSysVersion"): octets("v6.6.1,build123"),
				oid("fnSysSerial"):   octets("fixture"),
			}}
			var want []model.OID
			if tc.versionKey != "" {
				want = append(want, oid(tc.versionKey))
			}
			want = append(want, oid("fnSysSerial"))
			got, err := p.Inventory(t.Context(), r)
			if err != nil || !slices.Equal(r.reads, want) || got.Version.Value != tc.version || got.SerialCandidate.Value != "fixture" {
				t.Fatalf("got %+v, %v, reads %v, want %v", got, err, r.reads, want)
			}
		})
	}
}

func TestInvalidModelCannotFallBackToProductOID(t *testing.T) {
	t.Parallel()
	p := Provider{Driver: "layer3.dell", ObjectID: "1.3.6.1.4.1.674.10895.3084"}
	if p.Identity().Model.State != model.Present {
		t.Fatal("fixture requires a known product OID")
	}
	os10, _ := catalog.Lookup(p.Driver, "dell_os10_id_name")
	r := &observation{values: map[model.OID]model.Value{model.OID(os10.OID): octets("not an enum")}}
	out, err := p.Inventory(t.Context(), r)
	if !errors.Is(err, model.ErrMalformed) || out.Model.State != model.Invalid {
		t.Fatal(out, err)
	}
}
