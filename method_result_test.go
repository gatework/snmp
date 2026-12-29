package snmp_test

import (
	"context"
	"errors"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/gosnmp/gosnmp"

	"github.com/gatework/snmp"
)

// A strict transport spy makes any extra identification or widening visible.
type evidenceReader struct {
	*snapshotReader
	get      func(snmp.OID) (snmp.Value, error)
	requests []snmp.OID
}

func (r *evidenceReader) Read(_ context.Context, oid snmp.OID) (snmp.Value, error) {
	r.requests = append(r.requests, oid)
	return r.get(oid)
}

func observeTarget(t *testing.T, r snmp.Reader, q snmp.CollectionQuery, opts ...snmp.Option) snmp.DeviceResult {
	t.Helper()
	collector := snmp.BatchCollector{Dial: func(_ context.Context, id string) (*snmp.Client, error) {
		return snmp.New(r, append(opts, snmp.WithDeviceID(id))...)
	}}
	var result snmp.DeviceResult
	report, err := collector.Collect(t.Context(), []string{"fixture"}, q, func(_ context.Context, item snmp.DeviceResult) error {
		result = item
		return nil
	})
	if err != nil || report.Delivered != 1 || result.Snapshot == nil {
		t.Fatal(err, report, result.Err)
	}
	return result
}

func TestExactResultsPreserveEvidence(t *testing.T) {
	t.Parallel()
	const root = "1.3.6.1.2.1.31.1.1.1.1"
	const name = "IF-MIB::ifName"
	r := &evidenceReader{snapshotReader: newSnapshotReader(0), get: func(oid snmp.OID) (snmp.Value, error) {
		switch oid {
		case root + ".12":
			return octets("port12"), nil
		case root + ".13":
			return snmp.Value{}, snmp.ErrTransport
		case root + ".14":
			return snmp.Value{Kind: snmp.Missing, BERType: uint8(gosnmp.NoSuchInstance)}, snmp.ErrMissing
		case root + ".15":
			return snmp.Value{Kind: snmp.Missing, BERType: uint8(gosnmp.NoSuchObject)}, snmp.ErrMissing
		default:
			return snmp.Value{}, snmp.ErrMissing
		}
	}}
	q := snmp.CollectionQuery{Methods: []snmp.MethodQuery{
		{Name: name, Exact: "12"}, {Name: name, Exact: "13"}, {Name: root + ".13"},
		{Name: name, Exact: "14"}, {Name: name, Exact: "15"}, {Name: name, Exact: "16"},
		{Name: "IF-MIB::notHere"}, {Name: name, Exact: "1.2"},
	}}
	device := observeTarget(t, r, q)
	if device.Status != snmp.DevicePartial || !errors.Is(device.Err, snmp.ErrTransport) || !strings.Contains(device.Err.Error(), "exact=13") ||
		!slices.Equal(r.requests, []snmp.OID{root + ".12", root + ".13", root + ".14", root + ".15", root + ".16"}) || len(r.walks) != 0 {
		t.Fatal(device.Status, device.Err, r.requests, r.walks)
	}
	got := slices.Collect(device.Snapshot.MethodResults())
	coverage := slices.Collect(device.Snapshot.Coverage())
	if len(got) != len(q.Methods) || len(coverage) != len(got) {
		t.Fatal(len(got), len(coverage))
	}
	page, err := device.Snapshot.CollectionReport().Page(snmp.PageRequest{Device: "fixture", Snapshot: "frozen"})
	if err != nil || len(page.Rows) != len(got) || page.Rows[0].Name == page.Rows[1].Name || !strings.Contains(page.Rows[1].Name, "exact=13") {
		t.Fatal("report lost selector", page.Rows, err)
	}
	for i, item := range got {
		if item.Index != i || item.Query != q.Methods[i] || coverage[i].Query != item.Query || item.DeviceID != "fixture" ||
			item.CatalogVersion != snmp.DefaultCatalog().Version() || item.RulesVersion == "" {
			t.Fatal(i, item.Query, coverage[i])
		}
	}
	if !got[0].Conclusive() || got[0].PresentCount() != 1 || !errors.Is(got[1].Err, snmp.ErrTransport) || !errors.Is(got[2].Err, snmp.ErrTransport) ||
		got[2].Descriptor.Exact != "13" || got[2].Conclusive() || got[1].Stage != snmp.MethodReading {
		t.Fatal(got[:3])
	}
	if !got[3].Attempts[0].NoSuchInstance || !got[3].Conclusive() || got[3].PresentCount() != 0 ||
		!got[4].Conclusive() || !errors.Is(got[4].Err, snmp.ErrNoSuchObject) || !errors.Is(got[4].Err, snmp.ErrUnsupported) ||
		got[5].Attempts[0].NoSuchInstance || got[5].Sample.Data[0].Value.State != snmp.Absent {
		t.Fatal(got[3:6])
	}
	for _, item := range got[6:] {
		if item.Stage != snmp.MethodBinding || item.Conclusive() || item.Sample.Completion != snmp.Unverified || len(item.Attempts) != 0 {
			t.Fatal(item)
		}
	}
	got[0].Descriptor.Objects[0].Indexes[0].Name = "changed"
	got[0].Sample.Data[0].Raw.Value.Bytes[0] = '!'
	got[0].Attempts[0].Symbol = ""
	again := slices.Collect(device.Snapshot.MethodResults())[0]
	if string(again.Sample.Data[0].Raw.Value.Bytes) != "port12" || again.Attempts[0].Symbol != name || again.Descriptor.Objects[0].Indexes[0].Name == "changed" {
		t.Fatal("mutable result escaped")
	}
}

func TestMixedIdentityOutcomes(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		err  error
		keep bool
	}{
		{"unavailable", snmp.ErrMissing, true},
		{"unrecorded", snmp.ErrOfflineMiss, false},
		{"transport", errors.Join(snmp.ErrMissing, snmp.ErrTransport), false},
		{"canceled", errors.Join(snmp.ErrMissing, context.Canceled), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := &evidenceReader{snapshotReader: newSnapshotReader(0), get: func(oid snmp.OID) (snmp.Value, error) {
				if oid == "1.3.6.1.2.1.1.5.0" {
					return octets("fixture"), nil
				}
				return snmp.Value{}, tc.err
			}}
			q := snmp.CollectionQuery{Inventory: &snmp.InventoryQuery{}, Methods: []snmp.MethodQuery{{Name: "system.name"}, {Name: "SNMPv2-MIB::sysName"}},
				Scopes: []snmp.Scope{{Kind: snmp.VLANScope, Name: "10"}}}
			result := observeTarget(t, r, q, snmp.WithContextProvider(func(context.Context, snmp.ContextSpec, func(snmp.ScopeBinding) error) error {
				panic("borrowed a context without identification")
			}))
			got := slices.Collect(result.Snapshot.MethodResults())
			if result.Err == nil || len(got) != 2 || got[0].Stage != snmp.MethodIdentity || got[0].Conclusive() || got[1].Conclusive() != tc.keep ||
				len(r.walks) > 0 || slices.Contains(r.requests, "1.3.6.1.2.1.1.5.0") != tc.keep {
				t.Fatal(result.Err, got, r.requests, r.walks)
			}
			if tc.keep && (result.Status != snmp.DevicePartial || len(r.requests) != 4) {
				t.Fatal(result, r.requests)
			}
			children := slices.Collect(result.Snapshot.Scopes())
			if len(children) != 1 {
				t.Fatal(len(children))
			}
			for m := range children[0].MethodResults() {
				if m.Stage != snmp.MethodIdentity || m.Scope != q.Scopes[0] || m.Conclusive() || len(m.Attempts) != 0 {
					t.Fatal(m)
				}
			}
		})
	}
}

func TestRestrictedNativeRead(t *testing.T) {
	t.Parallel()
	r := fixtureMethods("")
	q := snmp.CollectionQuery{Methods: []snmp.MethodQuery{
		{Name: "CISCO-NETWORK-VIRTUALIZATION-OVERLAY-MIB::cnvoVNetVlan"},
		{Name: "CISCO-NETWORK-VIRTUALIZATION-OVERLAY-MIB::cnvoVNetVniType", Prefix: "1"},
	}}
	item := observeTarget(t, r, q)
	if !errors.Is(item.Err, snmp.ErrReadRestricted) || r.reads != 0 || len(r.walks) != 0 {
		t.Fatal(item.Err, r.reads, r.walks)
	}
	for m := range item.Snapshot.MethodResults() {
		if !errors.Is(m.Err, snmp.ErrReadRestricted) || m.Conclusive() {
			t.Fatal(m)
		}
	}
}

func TestMethodFallbackEvidence(t *testing.T) {
	t.Parallel()
	r := fixtureMethods("Cisco C3550")
	r.tables["1.3.6.1.4.1.9.5.1.4.1.1.10"] = []snapshotCell{{"2.7", integer(2)}}
	mapping, err := snmp.DefaultCatalog().Resolve("CISCO-STACK-MIB::portIfIndex")
	if err != nil {
		t.Fatal(err)
	}
	r.tables[mapping] = []snapshotCell{{"2.7", integer(12)}}
	q := snmp.CollectionQuery{Methods: []snmp.MethodQuery{{Name: "ports.duplex"}, {Name: "EtherLike-MIB::dot3StatsDuplexStatus"}}}
	item := observeTarget(t, r, q)
	got := slices.Collect(item.Snapshot.MethodResults())
	if item.Err != nil || item.Platform.Driver != "layer3.c3550" || len(got) != 2 || got[0].PresentCount() != 1 ||
		!got[1].Conclusive() || got[1].PresentCount() != 0 {
		t.Fatal(item, got)
	}
	a := got[0].Attempts
	row := got[0].Sample.Data[0]
	if len(a) != 3 || a[0].Fallback != "empty" || a[0].Symbol != got[1].Attempts[0].Symbol || a[1].Symbol != row.Symbol ||
		a[2].Symbol != "CISCO-STACK-MIB::portIfIndex" || row.SourceIndex != "2.7" || row.Index != "12" ||
		string(row.Value.Value.Bytes) != "full" || row.Raw.Value.Int != 2 {
		t.Fatal(a, row)
	}
	if len(r.walks) != 3 || r.walks["1.3.6.1.2.1.10.7.2.1.19"] != 1 {
		t.Fatal(r.walks)
	}
}

func TestMethodCancellationAccountsForRemainingWork(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	r := &cancelTableReader{fixtureMethods(""), cancel}
	d := openClient(t, r).Device()
	q := snmp.CollectionQuery{Methods: []snmp.MethodQuery{{Name: "IF-MIB::ifTable"}, {Name: "IF-MIB::ifName"}},
		Scopes: []snmp.Scope{{Kind: snmp.VLANScope, Name: "12"}, {Kind: snmp.VLANScope, Name: "14"}}}
	s, err := d.Collect(ctx, q)
	if !errors.Is(err, context.Canceled) || s == nil {
		t.Fatal(err)
	}
	got := slices.Collect(s.MethodResults())
	if len(got) != 2 || len(got[0].Attempts) != len(got[0].Descriptor.Objects) || got[0].Sample.Completion != snmp.Partial ||
		got[1].Stage != snmp.MethodPending || len(r.walks) != 1 {
		t.Fatal(got, r.walks)
	}
	children := slices.Collect(s.Scopes())
	if len(children) != 2 {
		t.Fatal(len(children))
	}
	for i, child := range children {
		for m := range child.MethodResults() {
			if m.Scope != q.Scopes[i] || m.Stage != snmp.MethodPending || !errors.Is(m.Err, context.Canceled) {
				t.Fatal(m)
			}
		}
	}
}

func BenchmarkMethodJoin(b *testing.B) {
	const size = 16 * 48
	mapping, err := snmp.DefaultCatalog().Resolve("CISCO-STACK-MIB::portIfIndex")
	if err != nil {
		b.Fatal(err)
	}
	const stack = "1.3.6.1.4.1.9.5.1.4.1.1.10"
	r := fixtureMethods("Cisco C3550")
	for i := range size {
		idx := snmp.Index(strconv.Itoa(i/48+1) + "." + strconv.Itoa(i%48+1))
		r.tables[stack] = append(r.tables[stack], snapshotCell{idx, integer(2)})
		r.tables[mapping] = append(r.tables[mapping], snapshotCell{idx, integer(int64(i + 1))})
	}
	c, err := snmp.New(r)
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() {
		if e := c.Close(); e != nil {
			b.Error(e)
		}
	})
	d, err := c.Discover(b.Context())
	if err != nil {
		b.Fatal(err)
	}
	q := snmp.CollectionQuery{Methods: []snmp.MethodQuery{{Name: "ports.duplex"}}}
	b.ReportAllocs()
	for b.Loop() {
		s, err := d.Collect(b.Context(), q)
		if err != nil {
			b.Fatal(err)
		}
		for m := range s.MethodResults() {
			if m.PresentCount() != size || len(m.Attempts) != 3 {
				b.Fatal(m.PresentCount(), len(m.Attempts))
			}
		}
	}
}
