package driver

import (
	"errors"
	"strings"
	"testing"

	"github.com/gatework/snmp/internal/mib"
)

// These local definitions exercise extension routing, without claiming that
// the vendor has published an accessible MIB for a given firmware release.
func supplementClient(t *testing.T, driver string, values map[string]string) *Client {
	t.Helper()
	var defs []mib.Object
	var rows []VarBind
	for key, text := range values {
		b, ok := lookupBinding(driver, key)
		if !ok {
			t.Fatal(key)
		}
		v := capText(text)
		if key == "id" {
			v = Value{Kind: ObjectID, OID: OID(text)}
		} else {
			defs = append(defs, mib.Object{Module: "LAB-MIB", Name: strings.ReplaceAll(key, "_", ""), OID: strings.TrimSuffix(b.OID, ".0"), Kind: "scalar", Type: "OCTETSTR", Access: "ReadOnly"})
		}
		rows = append(rows, VarBind{OID: OID(b.OID), Value: v})
	}
	c := observedClient(t, rows, nil)
	dir, err := c.Directory.Extend(defs)
	if err != nil {
		t.Fatal(err)
	}
	c.Directory = dir
	return c
}

func TestFortiAPInventoryWithExtension(t *testing.T) {
	c := supplementClient(t, fortiAPClass, map[string]string{"fap_version": "FP221E-v7.4.1", "fap_serial": "FAP12345"})
	var got Inventory
	if err := c.supplementInventory(t.Context(), fortiAPClass, &got); err != nil || got.Model.Value != "FP221E" || got.SerialCandidate.Value != "FAP12345" || got.Version.Value != "7.4.1" {
		t.Fatal(got, err)
	}
}

func TestQNAPInventoryWithPartialExtension(t *testing.T) {
	c := supplementClient(t, qnapClass, map[string]string{"id": "1.3.6.1.4.1.55062.2.4", "qnap_quts_firmware": "h5.2.0", "qnap_quts_model": "TS-42", "qnap_qts_model": "TS-ignored"})
	var got Inventory
	if err := c.supplementInventory(t.Context(), qnapClass, &got); !errors.Is(err, ErrUnsupported) || got.OS != "quts hero" || got.Model.Value != "TS-42" || got.Version.Value != "h5.2.0" || got.SerialCandidate.State != Unknown {
		t.Fatal(got, err)
	}
}

func TestJuniperMasterInventory(t *testing.T) {
	const roles Symbol = "jnxVirtualChassisMemberRole"
	for _, tc := range []struct {
		name          string
		coverage      Completion
		first, second uint64
		want          string
		err           error
	}{
		{"second", Complete, 2, 1, "serial-2", nil},
		{"none", Complete, 2, 3, "", nil},
		{"ambiguous", Complete, 1, 1, "", ErrMalformed},
		{"partial", Partial, 2, 1, "", ErrIncomplete},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := vendorPortsClient(t, juniperClass, map[Symbol]Completion{roles: tc.coverage},
				capRecord{roles, "1", capUint(tc.first)}, capRecord{roles, "2", capUint(tc.second)},
				capRecord{"jnxVirtualChassisMemberModel", "2", capText("ex4400")},
				capRecord{"jnxVirtualChassisMemberSerialnumber", "1", capText("serial-1")},
				capRecord{"jnxVirtualChassisMemberSerialnumber", "2", capText("serial-2")})
			var got Inventory
			if err := c.juniperInventory(c.operation(t.Context()), &got); !errors.Is(err, tc.err) || got.SerialCandidate.Value != tc.want {
				t.Fatal(got, err)
			}
		})
	}
}

func TestAerohiveBaseMACWithExtension(t *testing.T) {
	c := supplementClient(t, aerohiveClass, map[string]string{"ah_mac": "02fa:0102:0304"})
	c.profile.Store(&Profile{Driver: aerohiveClass})
	value, err := c.BaseMAC(t.Context())
	if err != nil || value.Completion != Complete || value.Data.State != Present || value.Data.Value.String() != "02:fa:01:02:03:04" {
		t.Fatal(value, err)
	}
}
