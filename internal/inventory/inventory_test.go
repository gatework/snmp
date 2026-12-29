package inventory

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/gatework/snmp/internal/catalog"
	"github.com/gatework/snmp/internal/model"
)

type observation struct {
	model.Reader
	values map[model.OID]model.Value
	reads  []model.OID
}

func (r *observation) Read(_ context.Context, oid model.OID) (model.Value, error) {
	r.reads = append(r.reads, oid)
	if v, ok := r.values[oid]; ok {
		return v, nil
	}
	return model.Value{}, model.ErrMissing
}

func octets(s string) model.Value { return model.Value{Kind: model.Octets, Bytes: []byte(s)} }

// Every declared input must be an accessible instance, never a table walk.
// FortiAP supplies numeric OIDs without access or type in the pinned catalog.
func TestInputBindings(t *testing.T) {
	t.Parallel()
	var devices []Provider
	for class := range strategies {
		devices = append(devices, Provider{Driver: class})
	}
	for family := range fortinetVersions {
		devices = append(devices, Provider{Driver: "layer3.fortinet", ObjectID: model.OID("1.3.6.1.4.1.12356." + family + ".1")})
	}
	var checked, unsupported int
	for _, p := range devices {
		class := p.Driver
		plan := p.strategy()
		var keys []string
		for _, src := range slices.Concat(plan.product, plan.version, plan.serial) {
			keys = append(keys, src.key)
		}
		if plan.manufacturer != "" {
			keys = append(keys, plan.manufacturer)
		}
		if plan.mac {
			keys = append(keys, "mac")
		}
		for _, key := range keys {
			b, ok := catalog.Lookup(class, key)
			if !ok || b.Column || b.OID == "" {
				t.Fatalf("missing instance %s.%s", class, key)
			}
			if !b.Readable() {
				if p.Driver != "layer2.fortiap" || (key != "fap_serial" && key != "fap_version") {
					t.Fatalf("unreadable %s.%s", class, key)
				}
				unsupported++
				continue
			}
			if b.Type != "OCTETSTR" && (key != "dell_os10_id_name" || b.Type != "INTEGER" || len(b.Enums) == 0) {
				t.Fatalf("unexpected syntax %+v", b)
			}
			checked++
		}
	}
	if checked == 0 || unsupported != 2 {
		t.Fatalf("checked %d, unsupported %d", checked, unsupported)
	}
}

func TestPrivateScalars(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, class, oid       string
		values                 map[string]model.Value
		wantModel, wantVersion string
		reads                  int
		wantErr                error
	}{
		{"Dell enum", "layer3.dell", "", map[string]model.Value{"dell_os10_id_name": {Kind: model.Integer, Int: 26}}, "s5248Fon", "", 3, nil},
		{"Dell name", "layer3.dell", "", map[string]model.Value{"dell_id_name": octets("PowerConnect 5548P"), "dell_os_ver": octets(" 6.1.2.0\x00")}, "5548", "6.1.2.0", 2, nil},
		{"Dell OID", "layer3.dell", "1.3.6.1.4.1.674.10895.3084", nil, "N3048EP-ON", "", 3, nil},
		{"FortiSwitch", "layer3.fortinet", "1.3.6.1.4.1.12356.106.1", map[string]model.Value{"fs_version": octets("FortiSwitch-124F v7.4.3,build123")}, "FS-124F", "7.4.3", 2, nil},
		{"FortiGate", "layer3.fortinet", "1.3.6.1.4.1.12356.101.1", map[string]model.Value{"fgSysVersion": octets("v7.2.1,buildxyz")}, "", "7.2.1", 2, nil},
		{"FortiAP", "layer2.fortiap", "", nil, "", "", 0, model.ErrUnsupported},
		{"Juniper", "layer3.juniper", "", map[string]model.Value{"vc_model": octets("ex4300"), "version": octets("20.3R1.8")}, "EX4300", "20.3R1.8", 3, nil},
		{"Juniper invalid", "layer3.juniper", "", map[string]model.Value{"vc_model": octets("\xff")}, "", "", 3, model.ErrMalformed},
		{"HP fallback", "layer2.hp", "", map[string]model.Value{"os_version": octets("\x00"), "os_version2": octets("WB.16.11")}, "", "WB.16.11", 4, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			p := Provider{Driver: tc.class, ObjectID: model.OID(tc.oid)}
			r := &observation{values: make(map[model.OID]model.Value)}
			for key, v := range tc.values {
				b, ok := catalog.Lookup(p.Driver, key)
				if !ok {
					t.Fatal(key)
				}
				r.values[model.OID(b.OID)] = v
			}
			out, err := p.Inventory(t.Context(), r)
			if !errors.Is(err, tc.wantErr) || len(r.reads) != tc.reads || out.Model.Value != tc.wantModel || out.Version.Value != tc.wantVersion {
				t.Fatalf("%+v %v reads %v", out, err, r.reads)
			}
			if errors.Is(err, model.ErrMalformed) && out.Model.State != model.Invalid {
				t.Fatal("invalid cell lost")
			}
		})
	}
}
