package schema

import (
	"errors"
	"testing"

	"github.com/gatework/snmp/internal/mib"
	"github.com/gatework/snmp/internal/model"
)

func TestSystemAliases(t *testing.T) {
	t.Parallel()
	var c Catalog
	for _, name := range []string{"sysDescr", "sysObjectID", "sysUpTime", "sysContact", "sysName", "sysLocation", "sysServices"} {
		oid, err := c.Resolve(model.Symbol("SNMPv2-MIB::" + name))
		if err != nil {
			t.Fatal(name, err)
		}
		o, err := NumericDefinition(c, oid)
		if err != nil || o.Module != "SNMPv2-MIB" || o.Name != name {
			t.Fatalf("%s: %+v, %v", oid, o, err)
		}
		aliases := c.LookupOID(model.OID(o.OID))
		if len(aliases) != 2 {
			t.Fatal(name, aliases)
		}
		aliases[0].Type = "BITS"
		if _, ok := systemAlias(c, aliases); ok {
			t.Fatal("combined conflicting wire types", name)
		}
		o.Module = "ALIAS-MIB"
		augmented, err := c.WithModules([]mib.Object{o})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := NumericDefinition(augmented, oid); !errors.Is(err, ErrConflict) {
			t.Fatal("silently preferred embedded definitions over an extra module", err)
		}
	}
}

func TestNumericDefinitionMostSpecific(t *testing.T) {
	t.Parallel()
	const base = "1.3.6.1.4.1.32473.33"
	broad := mib.Object{
		Module: "BROAD-MIB", Name: "metric", OID: base, Kind: "column", Column: true, Access: "ReadOnly", Type: "INTEGER",
		Indexes: []mib.Index{{Name: "key", Type: "OCTETSTR", Implied: true}},
	}
	narrow := mib.Object{Module: "NARROW-MIB", Name: "metric", OID: base + ".1", Kind: "scalar", Type: "INTEGER", Access: "ReadOnly"}
	dir, err := (Catalog{}).WithModules([]mib.Object{broad, narrow})
	if err != nil {
		t.Fatal(err)
	}
	// The suffix is invalid for the most specific definition. It must
	// not influence which definition wins or fall back to the broader one.
	o, err := NumericDefinition(dir, base+".1.2")
	if err != nil || o.Module != "NARROW-MIB" {
		t.Fatal(o, err)
	}
}
