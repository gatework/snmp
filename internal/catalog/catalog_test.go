package catalog

import (
	"strings"
	"testing"

	"github.com/gatework/snmp/internal/mib"
	"github.com/gatework/snmp/internal/schema"
)

func TestSelectedSources(t *testing.T) {
	for _, s := range sources {
		if len(s.Drivers) == 0 {
			t.Errorf("unused source %s", s.Key)
		}
		for _, driver := range s.Drivers {
			b, ok := Lookup(driver, s.Key)
			if !ok || b.OID != s.OID || b.Column != s.Column {
				t.Errorf("%s/%s changed wire identity: %+v", driver, s.Key, b)
			}
			if b.Readable() != strings.Contains(s.Symbol, "::") {
				t.Errorf("unexpected built-in availability for %s/%s: %+v", driver, s.Key, b)
			}
		}
	}
}

func TestScalarExtension(t *testing.T) {
	const driver, key = "layer2.fortiap", "fap_version"
	b, ok := Lookup(driver, key)
	if !ok || b.Readable() {
		t.Fatalf("unexpected built-in binding %+v", b)
	}
	for _, root := range []string{strings.TrimSuffix(b.OID, ".0"), b.OID} {
		dir, err := (schema.Catalog{}).Extend([]mib.Object{{Module: "LAB-MIB", Name: "firmware", OID: root, Kind: "scalar", Type: "OCTETSTR", Access: "ReadOnly"}})
		if err != nil {
			t.Fatal(err)
		}
		got, ok := LookupIn(driver, key, dir)
		if !ok || got.OID != b.OID || got.Readable() != (root != b.OID) {
			t.Errorf("root %s produced %+v", root, got)
		}
	}
}
