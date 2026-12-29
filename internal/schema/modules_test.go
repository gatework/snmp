package schema

import (
	"errors"
	"slices"
	"testing"

	"github.com/gatework/snmp/internal/mib"
	"github.com/gatework/snmp/internal/model"
)

func TestIsolatedModules(t *testing.T) {
	var base Catalog
	a := mib.Object{Dependencies: []string{"SNMPv2-SMI"}, Module: "ONE-MIB", Name: "probe", Kind: "column", Column: true, Entry: "ONE-MIB::testEntry", Table: "ONE-MIB::testTable", OID: "1.3.6.1.4.1.9999.1", Type: "INTEGER", Access: "ReadOnly", Indexes: []mib.Index{{Name: "n", Type: "INTEGER32"}}}
	b := mib.Clone(a)
	b.Module, b.Entry, b.Table = "TWO-MIB", "TWO-MIB::testEntry", "TWO-MIB::testTable"
	b.Indexes = append(b.Indexes, mib.Index{Name: "name", Type: "OCTETSTR", Implied: true})
	if _, err := base.Extend([]mib.Object{a, b}); !errors.Is(err, ErrConflict) {
		t.Fatalf("strict extension conflict: %v", err)
	}
	c, err := base.WithModules([]mib.Object{a, b})
	if err != nil {
		t.Fatal(err)
	}
	reversed, err := base.WithModules([]mib.Object{b, a})
	if err != nil || reversed.Version() != c.Version() {
		t.Fatalf("reverse %v %v", reversed.Version(), err)
	}
	if len(base.LookupOID(model.OID(a.OID))) != 0 || len(c.LookupOID(model.OID(a.OID))) != 2 {
		t.Fatal("incomplete reverse lookup")
	}
	if _, err = c.DecodeIndex("ONE-MIB::probe", "9.1"); !errors.Is(err, model.ErrMalformed) {
		t.Fatalf("wrong layout %v", err)
	}
	if _, err = c.DecodeIndex("TWO-MIB::probe", "9.1"); err != nil {
		t.Fatal(err)
	}
	want := []model.Symbol{"TWO-MIB::probe"}
	if !slices.Equal(c.Columns(model.Symbol(b.Table)), want) || !slices.Equal(c.Columns(model.Symbol(b.Entry)), want) || !slices.Equal(c.Symbols(b.Module), want) {
		t.Fatal("qualified columns missing")
	}
	a.Dependencies[0] = "corrupt"
	first, _ := c.Lookup("ONE-MIB::probe")
	if first.Dependencies[0] != "SNMPv2-SMI" {
		t.Fatal("aliased dependencies")
	}
	first.Type = "OCTETSTR"
	if _, err = c.WithModules([]mib.Object{first}); !errors.Is(err, ErrConflict) {
		t.Fatal("accepted changed declaration")
	}
}

func TestEmbeddedIdentity(t *testing.T) {
	var c Catalog
	if !slices.Contains(c.Symbols("IF-MIB"), "IF-MIB::ifName") || !slices.Contains(c.Columns("IF-MIB::ifXEntry"), "IF-MIB::ifName") {
		t.Fatal("missing ifName")
	}
	if slices.Contains(c.Columns("IF-MIB::ifEntry"), "IF-MIB::ifName") {
		t.Fatal("merged augmented table")
	}
	name, _ := c.Lookup("IF-MIB::ifName")
	if name.Augments != "IF-MIB::ifEntry" || name.Table != "IF-MIB::ifXTable" || name.DisplayHint != "255a" || len(name.SHA256) != 64 || len(name.Dependencies) == 0 {
		t.Fatalf("missing provenance %+v", name)
	}
	name.Dependencies[0] = "mutated"
	saved, _ := c.Lookup("IF-MIB::ifName")
	if saved.Dependencies[0] == "mutated" {
		t.Fatal("embedded alias")
	}
	cfm, _ := c.Lookup("IEEE802171-CFM-MIB::dot1agCfmStackMacAddress")
	secy, _ := c.Lookup("IEEE8021-SECY-MIB::secyIfTxMaxKeys")
	if cfm.OID != secy.OID || cfm.Type != "OCTETSTR" || secy.Type != "UNSIGNED32" || cfm.Entry != "IEEE802171-CFM-MIB::dot1agCfmStackEntry" || len(cfm.Indexes) != 4 || len(secy.Indexes) != 1 {
		t.Fatalf("ambiguous OID linked to the wrong parent: %+v %+v", cfm, secy)
	}
}
