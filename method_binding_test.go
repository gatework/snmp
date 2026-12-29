package snmp_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/gatework/snmp"
)

func TestBoundScalarAndInstance(t *testing.T) {
	t.Parallel()
	r := fixtureMethods("unknown")
	const column = "1.3.6.1.2.1.31.1.1.1.1"
	r.values[column+".12"] = octets("eth12")
	methods := openClient(t, r).Device().Methods()
	for _, tc := range []struct {
		q      snmp.MethodQuery
		symbol snmp.Symbol
		index  snmp.Index
		value  string
	}{
		{snmp.MethodQuery{Name: "1.3.6.1.2.1.1.5"}, "SNMPv2-MIB::sysName", "", "switch"},
		{snmp.MethodQuery{Name: ".1.3.6.1.2.1.1.5.0"}, "SNMPv2-MIB::sysName", "", "switch"},
		{snmp.MethodQuery{Name: column + ".0012"}, "IF-MIB::ifName", "12", "eth12"},
		{snmp.MethodQuery{Name: column, Exact: "12"}, "IF-MIB::ifName", "12", "eth12"},
		{snmp.MethodQuery{Name: "IF-MIB::ifName", Exact: "12"}, "IF-MIB::ifName", "12", "eth12"},
	} {
		start := r.reads
		m, err := methods.Bind(tc.q)
		if err != nil || r.reads != start {
			t.Fatal(tc.q, err, r.reads)
		}
		d := m.Describe()
		if d.Name != string(tc.symbol) || d.Exact != tc.index || d.Prefix != "" {
			t.Fatal(tc.q, d)
		}
		d.Objects[0].Name = "changed"
		if m.Describe().Objects[0].Name == "changed" {
			t.Fatal("mutable description")
		}
		got, err := m.Read(t.Context())
		if err != nil || got.Completion != snmp.Complete || len(got.Data) != 1 {
			t.Fatal(tc.q, got, err)
		}
		row := got.Data[0]
		if row.SourceIndex != tc.index || row.Symbol != tc.symbol || string(row.Value.Value.Bytes) != tc.value {
			t.Fatal(tc.q, row)
		}
		check, err := m.Check(t.Context())
		if err != nil || !check.Observed || check.Rows != 1 {
			t.Fatal(tc.q, check, err)
		}
		if _, err = m.At(t.Context(), "14"); !errors.Is(err, snmp.ErrMalformed) {
			t.Fatal(tc.q, err)
		}
		if _, err = m.Prefix(t.Context(), "7"); !errors.Is(err, snmp.ErrMalformed) {
			t.Fatal(tc.q, err)
		}
		if r.reads != start+2 || len(r.walks) != 0 {
			t.Fatal(tc.q, r.reads, r.walks)
		}
	}
}

func TestBoundPrefixAndCompoundIndex(t *testing.T) {
	t.Parallel()
	const root = "1.3.6.1.2.1.17.7.1.2.2.1.2"
	const index = "7.0.1.2.3.4.0"
	r := fixtureMethods("")
	r.tables[root+".7"] = []snapshotCell{{"0.1.2.3.4.0", integer(12)}}
	r.values[root+"."+index] = integer(12)
	d := openClient(t, r).Device()
	prefix, err := d.Methods().Bind(snmp.MethodQuery{Name: root, Prefix: "7"})
	if err != nil || prefix.Describe().Prefix != "7" {
		t.Fatal(err, prefix)
	}
	for _, m := range []snmp.Method{prefix, resolve(t, d, root+"."+index)} {
		out, err := m.Read(t.Context())
		if err != nil || len(out.Data) != 1 || out.Data[0].Index != index || out.Data[0].Value.Value.Int != 12 {
			t.Fatal(out, err)
		}
		if _, err := m.At(t.Context(), "8.0.1.2.3.4.0"); !errors.Is(err, snmp.ErrMalformed) {
			t.Fatal(err)
		}
	}
	if r.reads != 1 || len(r.walks) != 1 || r.walks[root+".7"] != 1 {
		t.Fatal(r.reads, r.walks)
	}
}

func TestBindingFailuresAreLocal(t *testing.T) {
	t.Parallel()
	r := fixtureMethods("")
	d := openClient(t, r).Device()
	ambiguous, ok := d.Catalog().Lookup("IEEE8021-SECY-MIB::secyIfTxMaxKeys")
	if !ok {
		t.Fatal("missing ambiguity fixture")
	}
	const fdb = "1.3.6.1.2.1.17.7.1.2.2.1.2"
	for _, tc := range []struct {
		q    snmp.MethodQuery
		want error
	}{
		{snmp.MethodQuery{Name: "1.3..6.1"}, snmp.ErrInvalidOID},
		{snmp.MethodQuery{Name: "3.1.1"}, snmp.ErrInvalidOID},
		{snmp.MethodQuery{Name: "1.3.6.1.2.1.1.5.1"}, snmp.ErrMalformed},
		{snmp.MethodQuery{Name: "1.3.6.1.2.1.1.5.0", Exact: "0"}, snmp.ErrMalformed},
		{snmp.MethodQuery{Name: fdb + ".7"}, snmp.ErrMalformed},
		{snmp.MethodQuery{Name: fdb + ".7.0.1.2.3.4.0", Prefix: "7"}, snmp.ErrMalformed},
		{snmp.MethodQuery{Name: fdb, Prefix: "7.0"}, snmp.ErrMalformed},
		{snmp.MethodQuery{Name: fdb, Prefix: "7", Exact: "8"}, snmp.ErrMalformed},
		{snmp.MethodQuery{Name: "ports.name", Exact: "0"}, snmp.ErrMalformed},
		{snmp.MethodQuery{Name: "switching.forwarding", Exact: "8"}, snmp.ErrMalformed},
		{snmp.MethodQuery{Name: "ports.mau_duplex", Prefix: "7"}, snmp.ErrMalformed},
		{snmp.MethodQuery{Name: "1.3.6.1.4.1.32473.999.0"}, snmp.ErrUnsupported},
		{snmp.MethodQuery{Name: ambiguous.OID}, snmp.ErrCatalogConflict},
		{snmp.MethodQuery{Name: ambiguous.OID + ".12"}, snmp.ErrCatalogConflict},
	} {
		if _, err := d.Methods().Bind(tc.q); !errors.Is(err, tc.want) {
			t.Errorf("Bind(%+v) got %v, want %v", tc.q, err, tc.want)
		}
	}
	if _, err := d.Methods().Bind(snmp.MethodQuery{Name: "IEEE8021-SECY-MIB::secyIfTxMaxKeys", Exact: "12"}); err != nil {
		t.Fatal(err)
	}
	if r.reads != 0 || len(r.walks) != 0 {
		t.Fatal("binding performed device I/O")
	}
}

func TestNumericLongInstance(t *testing.T) {
	t.Parallel()
	o := snmp.MIBObject{
		Module: "TEST-MIB", Name: "extended", OID: "1.3.6.1.4.1.32473.71",
		Kind: "column", Column: true, Type: "INTEGER", Access: "ReadOnly",
		Indexes: []snmp.MIBIndex{{Name: "key", Type: "OCTETSTR", Implied: true}},
	}
	dir, err := snmp.DefaultCatalog().Extend([]snmp.MIBObject{o})
	if err != nil {
		t.Fatal(err)
	}
	d := openClient(t, fixtureMethods(""), snmp.WithCatalog(dir)).Device()
	key := strings.Repeat("240.", 70) + "0"
	m := resolve(t, d, o.OID+"."+key)
	if string(m.Describe().Exact) != key {
		t.Fatal(m.Describe())
	}
}

func TestBoundBusinessSelection(t *testing.T) {
	t.Parallel()
	lib, err := snmp.LoadLibrary(t.Context(), snmp.LibraryConfig{Rules: []byte(`{"version":1,"rules":[{
		"id":"inventory","match":{},"methods":{
			"lab.name":{"sources":[{"algorithm":"ports.name"}]},
			"lab.learning":{"sources":[{"algorithm":"switching.forwarding"}]}
		}
	}]}`)})
	if err != nil {
		t.Fatal(err)
	}
	r := fixtureMethods("test")
	r.values["1.3.6.1.2.1.31.1.1.1.1.12"] = octets("eth12")
	d, err := openClient(t, r, snmp.WithLibrary(lib)).Discover(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	reads := r.reads
	if _, err = d.Methods().Bind(snmp.MethodQuery{Name: "lab.learning", Exact: "12"}); !errors.Is(err, snmp.ErrMalformed) {
		t.Fatal("bound composite index as port", err)
	}
	m, err := d.Methods().Bind(snmp.MethodQuery{Name: "lab.name", Exact: "12"})
	if err != nil || r.reads != reads || len(r.walks) != 0 {
		t.Fatal(err, r.reads, r.walks)
	}
	got, err := m.Read(t.Context())
	if err != nil || len(got.Data) != 1 || got.Data[0].Index != "12" || string(got.Data[0].Value.Value.Bytes) != "eth12" {
		t.Fatal(got, err)
	}
}

type cancelTableReader struct {
	*methodReader
	cancel context.CancelFunc
}

func (r *cancelTableReader) Walk(ctx context.Context, oid snmp.OID, yield func(snmp.Index, snmp.Value) error) (snmp.Observation, error) {
	obs, err := r.methodReader.Walk(ctx, oid, yield)
	r.cancel()
	return obs, err
}

func TestCanceledTableNeverComplete(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	r := &cancelTableReader{fixtureMethods(""), cancel}
	d := openClient(t, r).Device()
	m := resolve(t, d, "IF-MIB::ifTable")
	if len(m.Describe().Objects) < 2 {
		t.Fatal("expected multiple columns")
	}
	got, err := m.Read(ctx)
	if !errors.Is(err, context.Canceled) || got.Completion != snmp.Partial || len(r.walks) != 1 {
		t.Fatal(got, err, r.walks)
	}
}

func BenchmarkBindMethod(b *testing.B) {
	c, err := snmp.New(fixtureMethods(""))
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() {
		if err := c.Close(); err != nil {
			b.Error(err)
		}
	})
	methods := c.Device().Methods()
	for _, q := range []snmp.MethodQuery{
		{Name: "IF-MIB::ifName", Exact: "12"},
		{Name: "1.3.6.1.2.1.31.1.1.1.1.12"},
		{Name: "1.3.6.1.2.1.1.3.0"},
		{Name: "ports.duplex", Exact: "12"},
	} {
		b.Run(q.Name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if _, err := methods.Bind(q); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
