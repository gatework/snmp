package snmp_test

import (
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/gatework/snmp"
)

func extension() snmp.MIBObject {
	return snmp.MIBObject{Module: "LAB-MIB", Name: "labValue", OID: "1.3.6.1.4.1.32473.701.1", Kind: "column", Column: true, Type: "INTEGER", Access: "ReadOnly", Enums: map[string]int64{"ready": 1}, Indexes: []snmp.MIBIndex{
		{Name: "key", Type: "OCTETSTR", Ranges: [][2]uint32{{2, 2}}},
		{Name: "oid", Type: "OBJECTID"},
		{Name: "address", Type: "IPADDR"},
		{Name: "tail", Type: "OCTETSTR", Implied: true},
	}}
}

func TestCatalogIsolation(t *testing.T) {
	ctx := t.Context()
	base := snmp.DefaultCatalog()
	if !slices.Contains(base.Modules(), "IF-MIB") {
		t.Fatal("missing module")
	}
	o := extension()
	blob, err := json.Marshal([]snmp.MIBObject{o})
	if err != nil {
		t.Fatal(err)
	}
	list, err := snmp.ParseExtension(blob)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = snmp.ParseExtension(append(blob, blob...)); !errors.Is(err, snmp.ErrMalformed) {
		t.Fatal(err)
	}
	dir, err := base.Extend(list)
	if err != nil || dir.Version() == base.Version() {
		t.Fatal(err)
	}
	const sym = "LAB-MIB::labValue"
	if _, ok := base.Lookup(sym); ok {
		t.Fatal("process-wide extension")
	}
	list[0].Indexes[0].Ranges[0][0] = 33
	list[0].Enums["ready"] = 3
	a, ok := dir.Lookup(sym)
	if !ok || !reflect.DeepEqual(a, o) {
		t.Fatalf("%v", a)
	}
	a.Indexes[0].Ranges[0][0] = 22
	if got := dir.LookupOID(snmp.OID(o.OID)); len(got) != 1 || !reflect.DeepEqual(got[0], o) {
		t.Fatal(got)
	}
	parts := []snmp.IndexPart{
		{Name: "key", Value: octets("AB")}, {Name: "oid", Value: snmp.Value{Kind: snmp.ObjectID, OID: "1.3.6.1"}},
		{Name: "address", Value: snmp.Value{Kind: snmp.Address, Bytes: []byte{192, 0, 2, 1}}},
		{Name: "tail", Value: octets("Z")},
	}
	idx, err := dir.EncodeIndex(sym, parts...)
	if err != nil || idx != "65.66.4.1.3.6.1.192.0.2.1.90" {
		t.Fatal(idx, err)
	}
	back, err := dir.DecodeIndex(sym, idx)
	if err != nil || !reflect.DeepEqual(back, parts) {
		t.Fatal(back, err)
	}
	if !dir.ValidPrefix(sym, "65.66") || dir.ValidPrefix(sym, "65.66.4.1") {
		t.Fatal("invalid prefix boundary")
	}
	o.Name = "labOther"
	if _, err = dir.Extend([]snmp.MIBObject{o}); !errors.Is(err, snmp.ErrCatalogConflict) {
		t.Fatal(err)
	}
	o.OID += ".5"
	o.Indexes[0].Implied = true
	if _, err = dir.Extend([]snmp.MIBObject{o}); !errors.Is(err, snmp.ErrMalformed) {
		t.Fatal(err)
	}
	c := openClient(t, recorded(t, "demo"), snmp.WithCatalog(dir))
	if _, ok := c.Device().Catalog().Lookup(sym); !ok || c.Device().Catalog().Version() != dir.Version() {
		t.Fatal("extension ignored")
	}
	if _, err = snmp.Get(ctx, c.Reader(), dir, snmp.Scalar[string]{Symbol: sym, Decode: snmp.Text}); !errors.Is(err, snmp.ErrMalformed) {
		t.Fatal(err)
	}
	if _, err = snmp.ReadColumn(ctx, c.Reader(), dir, snmp.Column[string]{Symbol: "SNMPv2-MIB::sysName", Decode: snmp.Text}); !errors.Is(err, snmp.ErrMalformed) {
		t.Fatal(err)
	}
	v, err := snmp.Get(ctx, c.Reader(), dir, snmp.Scalar[string]{Symbol: "SNMPv2-MIB::sysName", Decode: snmp.Text})
	if err != nil || v.Value != "demo" {
		t.Fatal(v, err)
	}
}

func FuzzIndexRoundTrip(f *testing.F) {
	f.Add("42.7")
	f.Add("0.1")
	f.Add("1.2.3")
	dir := snmp.DefaultCatalog()
	const sym = "IF-MIB::ifStackStatus"
	f.Fuzz(func(t *testing.T, s string) {
		parts, err := dir.DecodeIndex(sym, snmp.Index(s))
		if err != nil {
			return
		}
		idx, err := dir.EncodeIndex(sym, parts...)
		if err != nil || string(idx) != s {
			t.Fatal(idx, err)
		}
	})
}

func TestParseExtensionRejectsAmbiguousDefinitions(t *testing.T) {
	for _, data := range []string{
		`[{"oid":"1.2","oid":"1.3"}]`,
		`[{"oid":"1.2","\u006fid":"1.3"}]`,
		`[{"enums":{"up":1,"up":2}}]`,
		`[{"ranges":[[1,2,3]]}]`,
		`[{"ranges":[[0]]}]`,
		`[{"indexes":[{"ranges":[[1,2,3]]}]}]`,
		`[{"indexes":[{"ranges":[[null,1]]}]}]`,
		`[{"indexes":[null]}]`,
		`[{"name":"x","Name":"y"}]`,
		`[{"name":"\ud800"}]`,
		"[{\"name\":\"\xff\"}]",
		`[null]`,
		`null`,
		`[] {}`,
	} {
		if got, err := snmp.ParseExtension([]byte(data)); !errors.Is(err, snmp.ErrMalformed) || got != nil {
			t.Errorf("ambiguous extension %q returned %v, %v", data, got, err)
		}
	}
}

func TestCatalogExtensionIdentity(t *testing.T) {
	base := snmp.DefaultCatalog()
	first := extension()
	second := snmp.MIBObject{Module: first.Module, Name: "labOther", OID: "1.3.6.1.4.1.32473.701.2", Kind: "scalar", Type: "INTEGER", Access: "ReadOnly"}
	a, err := base.Extend([]snmp.MIBObject{first, second})
	if err != nil {
		t.Fatal(err)
	}
	b, err := base.Extend([]snmp.MIBObject{second})
	if err != nil {
		t.Fatal(err)
	}
	b, err = b.Extend([]snmp.MIBObject{first})
	if err != nil || b.Version() != a.Version() {
		t.Fatalf("catalog versions differ %s %s: %v", a.Version(), b.Version(), err)
	}
	if got := a.LookupOID(snmp.OID("." + first.OID)); len(got) != 1 || !reflect.DeepEqual(got[0], first) {
		t.Errorf("dotted extension OID lookup returned %v", got)
	}
	first.Indexes[1].Ranges = [][2]uint32{}
	second.Enums = map[string]int64{}
	second.Ranges = [][2]int64{}
	second.Indexes = []snmp.MIBIndex{}
	again, err := a.Extend([]snmp.MIBObject{first, second})
	if err != nil || again.Version() != a.Version() {
		t.Errorf("equivalent definitions were not idempotent: %v", err)
	}
	first.Indexes[0].Ranges[0][0] = 1
	if _, err = a.Extend([]snmp.MIBObject{first}); !errors.Is(err, snmp.ErrCatalogConflict) {
		t.Errorf("changed size constraint: %v", err)
	}
	changed, err := base.Extend([]snmp.MIBObject{first, second})
	if err != nil || changed.Version() == a.Version() {
		t.Errorf("changed size constraint did not affect version: %v", err)
	}
}

func TestCatalogRejectsUnencodableMetadata(t *testing.T) {
	for _, change := range []func(*snmp.MIBObject){
		func(o *snmp.MIBObject) { o.Name = "invalid\xff" },
		func(o *snmp.MIBObject) { o.Indexes[0].Syntax = "invalid\xff" },
		func(o *snmp.MIBObject) { o.Enums["invalid\xff"] = 9 },
		func(o *snmp.MIBObject) {
			o.Indexes = []snmp.MIBIndex{{Name: "large", Type: "OCTETSTR", Ranges: [][2]uint32{{121, 500}}}}
		},
		func(o *snmp.MIBObject) {
			o.Indexes = []snmp.MIBIndex{{Name: "huge", Type: "INTEGER32", Ranges: [][2]uint32{{1 << 31, 1<<31 + 1}}}}
		},
		func(o *snmp.MIBObject) {
			o.Indexes = []snmp.MIBIndex{{Name: "short", Type: "OBJECTID", Ranges: [][2]uint32{{0, 1}}}}
		},
		func(o *snmp.MIBObject) {
			o.OID = "1.3" + strings.Repeat(".21", 125)
			o.Indexes = []snmp.MIBIndex{{Name: "ip", Type: "NETADDR"}}
		},
	} {
		o := extension()
		change(&o)
		if _, err := snmp.DefaultCatalog().Extend([]snmp.MIBObject{o}); !errors.Is(err, snmp.ErrMalformed) {
			t.Errorf("accepted unencodable definition %+v (%v)", o, err)
		}
	}
}

func TestCatalogPrefixFitsFullInstance(t *testing.T) {
	o := extension()
	o.OID = "1.3" + strings.Repeat(".21", 120)
	o.Indexes = []snmp.MIBIndex{{Name: "label", Type: "OCTETSTR"}, {Name: "ip", Type: "NETADDR"}}
	dir, err := snmp.DefaultCatalog().Extend([]snmp.MIBObject{o})
	if err != nil {
		t.Fatal(err)
	}
	const name = "LAB-MIB::labValue"
	if !dir.ValidPrefix(name, "0") || dir.ValidPrefix(name, "1.65") {
		t.Error("only an empty first component leaves room for the five-arc NetworkAddress")
	}
	if _, err = dir.DecodeIndex(name, "0.1.192.0.2.1"); err != nil {
		t.Errorf("128-arc instance rejected: %v", err)
	}
}
