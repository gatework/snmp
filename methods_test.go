package snmp_test

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/fstest"

	"github.com/gatework/snmp"
)

const localMIB = `LAB-EDGE-MIB DEFINITIONS ::= BEGIN
IMPORTS OBJECT-TYPE, enterprises FROM SNMPv2-SMI;
edgeRoot OBJECT IDENTIFIER ::= { enterprises 59991 }
edgeVersion OBJECT-TYPE
 SYNTAX OCTET STRING (SIZE(1..16))
 MAX-ACCESS read-only
 STATUS current
 DESCRIPTION "Model build."
 ::= { edgeRoot 1 }
sysName OBJECT-TYPE
 SYNTAX OCTET STRING
 MAX-ACCESS read-only
 STATUS current
 DESCRIPTION "Label in another namespace."
 ::= { edgeRoot 2 }
END`

type methodReader struct {
	*snapshotReader
	description string
	values      map[snmp.OID]snmp.Value
	reads       int
}

func fixtureMethods(description string) *methodReader {
	return &methodReader{snapshotReader: newSnapshotReader(1), description: description, values: map[snmp.OID]snmp.Value{
		"1.3.6.1.2.1.1.2.0":     {Kind: snmp.ObjectID, OID: "1.3.6.1.4.1.59991.9"},
		"1.3.6.1.2.1.1.3.0":     {Kind: snmp.Unsigned, Uint: 120},
		"1.3.6.1.2.1.1.5.0":     octets("switch"),
		"1.3.6.1.2.1.1.7.0":     integer(6),
		"1.3.6.1.4.1.59991.1.0": octets("build7"),
	}}
}

func (r *methodReader) Read(_ context.Context, oid snmp.OID) (snmp.Value, error) {
	r.reads++
	if oid == "1.3.6.1.2.1.1.1.0" {
		return octets(r.description), nil
	}
	if v, ok := r.values[oid]; ok {
		return v, nil
	}
	return snmp.Value{}, snmp.ErrMissing
}

func resolve(t *testing.T, d *snmp.Device, name string) snmp.Method {
	t.Helper()
	m, err := d.Methods().Resolve(name)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func TestRuntimeLibrary(t *testing.T) {
	fsys := fstest.MapFS{"edge.mib": {Data: []byte(localMIB)}}
	doc := []byte(`{"version":1,"rules":[{"id":"lab","match":{"objectID":"1.3.6.1.4.1.59991","version":"^7"},"methods":{
 "system.name":{"sources":[{"symbol":"LAB-EDGE-MIB::edgeVersion"}]},
 "ports.name":{"sources":[{"symbol":"IF-MIB::ifDescr"}]},
 "ports.alias":{"disabled":true},
 "lab.build":{"sources":[{"symbol":"LAB-EDGE-MIB::edgeVersion"}]}
 }}]}`)
	lib, err := snmp.LoadLibrary(t.Context(), snmp.LibraryConfig{FS: fsys, Modules: []string{"LAB-EDGE-MIB"}, Rules: doc})
	if err != nil {
		t.Fatal(err)
	}
	delete(fsys, "edge.mib")
	clear(doc)
	r := fixtureMethods("Laboratory")
	c := openClient(t, r, snmp.WithLibrary(lib))
	before := c.Device()
	if _, err = before.Methods().Resolve("lab.build"); !errors.Is(err, snmp.ErrUnsupported) || r.reads != 0 {
		t.Fatal(err, r.reads)
	}
	d, err := c.Discover(t.Context(), snmp.Evidence{Firmware: "7.1"})
	if err != nil || r.reads != 3 || len(r.walks) > 0 {
		t.Fatal(err, r.reads, r.walks)
	}
	method := resolve(t, d, "lab.build")
	if r.reads != 3 || lib.Version() == "" || method.Describe().Objects[0].SHA256 == "" {
		t.Fatal("missing provenance or unexpected I/O")
	}
	if _, err = d.Methods().Resolve("sysName"); !errors.Is(err, snmp.ErrCatalogConflict) {
		t.Fatal(err)
	}
	if _, err = d.Methods().Resolve("ports.alias"); !errors.Is(err, snmp.ErrUnsupported) {
		t.Fatal(err)
	}
	sys, err := d.System(t.Context())
	if err != nil || sys.Data.Name.Value != "build7" {
		t.Fatal(err, sys)
	}
	ports, err := d.Ports().List(t.Context())
	if err != nil || len(ports.Data) != 1 || ports.Data[0].Name.Value != "eth1" {
		t.Fatal(err, ports)
	}
	snapshot, err := d.Ports().Snapshot(t.Context(), snmp.PortQuery{})
	if err != nil {
		t.Fatal(err)
	}
	keys := snapshot.Data.LookupKey("eth1")
	if len(keys.Data) != 1 || !slices.Equal(keys.Data[0].Sources, []snmp.Symbol{"IF-MIB::ifDescr"}) {
		t.Fatal(keys)
	}
	evidence := []snmp.PortSource{{Symbol: "IF-MIB::ifDescr", SourceIndex: "1"}}
	if !slices.Equal(keys.Data[0].Evidence, evidence) {
		t.Fatal(keys)
	}
	keys.Data[0].Evidence[0].SourceIndex = "2"
	if !slices.Equal(snapshot.Data.LookupKey("eth1").Data[0].Evidence, evidence) {
		t.Fatal("port evidence mutated")
	}
	after, err := c.Discover(t.Context(), snmp.Evidence{Firmware: "8"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = after.Methods().Resolve("lab.build"); !errors.Is(err, snmp.ErrUnsupported) {
		t.Fatal(err)
	}
	result, err := method.Read(t.Context())
	if err != nil || len(result.Data) != 1 || string(result.Data[0].Value.Value.Bytes) != "build7" {
		t.Fatal(err, result)
	}
	if _, err = snmp.New(r, snmp.WithLibrary(lib), snmp.WithCatalog(lib.Catalog())); !errors.Is(err, snmp.ErrMalformed) {
		t.Fatal(err)
	}
}

func TestDuplexSelection(t *testing.T) {
	const ether snmp.OID = "1.3.6.1.2.1.10.7.2.1.19"
	const stack snmp.OID = "1.3.6.1.4.1.9.5.1.4.1.1.10"
	for _, tc := range []struct {
		desc   string
		modern bool
		want   snmp.Duplex
	}{
		{"Cisco C3550 modern", true, snmp.HalfDuplex}, {"Cisco C3550 legacy", false, snmp.FullDuplex},
	} {
		t.Run(tc.desc, func(t *testing.T) {
			r := fixtureMethods(tc.desc)
			if tc.modern {
				r.tables[ether] = []snapshotCell{{"1", integer(2)}}
			}
			mapping, err := snmp.DefaultCatalog().Resolve("CISCO-STACK-MIB::portIfIndex")
			if err != nil {
				t.Fatal(err)
			}
			r.tables[stack] = []snapshotCell{{"2.7", integer(2)}}
			r.tables[mapping] = []snapshotCell{{"2.7", integer(1)}}
			c := openClient(t, r)
			d, err := c.Discover(t.Context())
			if err != nil || d.Profile().Driver != "layer3.c3550" {
				t.Fatal(err, d.Profile())
			}
			q := snmp.MethodQuery{Name: "ports.duplex"}
			s, err := d.Collect(t.Context(), snmp.CollectionQuery{Methods: []snmp.MethodQuery{q}, Ports: &snmp.PortQuery{State: true}})
			if err != nil {
				t.Fatal(err)
			}
			port, ok := s.Ports().Observation(1)
			if !ok || port.State.Data.Duplex.Value != tc.want {
				t.Fatal(port)
			}
			rows, ok := s.Method(q)
			if !ok || len(rows.Data) != 1 || string(rows.Data[0].Value.Value.Bytes) != string(tc.want) || rows.Data[0].Raw.Value.Int != 2 {
				t.Fatal(rows)
			}
			if r.walks[ether] != 1 || tc.modern && r.walks[stack] != 0 || !tc.modern && (r.walks[stack] != 1 || rows.Data[0].SourceIndex != "2.7") {
				t.Fatal(r.walks, rows)
			}
			clear(rows.Data[0].Value.Value.Bytes)
			copyRows, _ := s.Method(q)
			if string(copyRows.Data[0].Value.Value.Bytes) != string(tc.want) {
				t.Fatal("snapshot leaked mutable bytes")
			}
		})
	}
}

func TestPartialAndInvalidMethods(t *testing.T) {
	r := fixtureMethods("C3550")
	c := openClient(t, r)
	d, err := c.Discover(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	r.partial = "1.3.6.1.2.1.10.7.2.1.19"
	got, err := resolve(t, d, "ports.duplex").Read(t.Context())
	if !errors.Is(err, snmp.ErrIncomplete) || got.Completion != snmp.Partial || len(r.walks) != 1 {
		t.Fatal(got, err, r.walks)
	}
	r.tables["1.3.6.1.2.1.31.1.1.1.1"] = []snapshotCell{{"1", octets(strings.Repeat("x", 256))}}
	ports, err := d.Ports().List(t.Context())
	if !errors.Is(err, snmp.ErrMalformed) || ports.Completion != snmp.Partial || len(ports.Data) != 1 || ports.Data[0].Name.State != snmp.Invalid {
		t.Fatal(ports, err)
	}
	if _, err = resolve(t, d, "IF-MIB::ifName").At(t.Context(), "1.2"); !errors.Is(err, snmp.ErrMalformed) {
		t.Fatal(err)
	}
}

func TestExternalEvidenceCannotConfirm(t *testing.T) {
	r := fixtureMethods("Laboratory")
	r.snapshotReader = endpointReader()
	lib, err := snmp.LoadLibrary(t.Context(), snmp.LibraryConfig{Rules: []byte(`{"version":1,"rules":[{"id":"supplement","match":{},"providers":{"topology":"layer3.arista"}}]}`)})
	if err != nil {
		t.Fatal(err)
	}
	d, err := openClient(t, r, snmp.WithLibrary(lib)).Discover(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	s, err := d.Collect(t.Context(), snmp.CollectionQuery{Endpoints: &snmp.EndpointQuery{}})
	if err != nil {
		t.Fatal(err)
	}
	ip := s.Endpoints().LookupIP(netip.MustParseAddr("192.0.2.1"))
	if len(ip.Locations) != 1 || ip.Confirmed.State == snmp.Present || ip.Locations[0].Confirmed.State == snmp.Present {
		t.Fatal(ip)
	}
	if !slices.Contains(ip.Reasons, snmp.ReasonUntrustedSource) || slices.Contains(ip.Reasons, snmp.ReasonIncomplete) {
		t.Fatal(ip.Reasons)
	}
	status := snmp.Unverified
	for c := range s.Coverage() {
		if c.Domain == "endpoints" {
			status = c.Completion
		}
	}
	if status != snmp.Complete {
		t.Fatal(status)
	}
	r.partial = "1.3.6.1.2.1.2.2.1.8"
	partial, err := d.Collect(t.Context(), snmp.CollectionQuery{Endpoints: &snmp.EndpointQuery{}})
	if !errors.Is(err, snmp.ErrIncomplete) {
		t.Fatal(err)
	}
	ip = partial.Endpoints().LookupIP(netip.MustParseAddr("192.0.2.1"))
	if !slices.Contains(ip.Reasons, snmp.ReasonUntrustedSource) || !slices.Contains(ip.Reasons, snmp.ReasonIncomplete) {
		t.Fatal(ip.Reasons)
	}
}

func TestReadRuleNativeDependency(t *testing.T) {
	cfg := snmp.LibraryConfig{Rules: []byte(`{"version":1,"rules":[{"id":"a","match":{},"methods":{"system.name":{"sources":[{"algorithm":"inventory.version"}]}}}]}`)}
	lib, err := snmp.LoadLibrary(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	r := fixtureMethods("Cisco C3550")
	d, err := openClient(t, r, snmp.WithLibrary(lib)).Discover(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	_, _ = d.System(t.Context())
	if r.reads > 25 {
		t.Fatal("recursive system dependency")
	}
}

func TestPinnedMethodHandles(t *testing.T) {
	c := openClient(t, recorded(t, "demo"))
	name := resolve(t, c.Device(), "sysName")
	if _, err := resolve(t, c.Device(), "SNMPv2-MIB::sysORDescr").Read(t.Context()); !errors.Is(err, snmp.ErrOfflineMiss) {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			data, err := name.Read(t.Context())
			if err != nil || len(data.Data) != 1 || string(data.Data[0].Value.Value.Bytes) != "demo" {
				t.Error(err, data)
			}
			desc := name.Describe()
			desc.Objects[0].Name = "mutated"
		})
	}
	if _, err := c.Discover(t.Context()); err != nil {
		t.Fatal(err)
	}
	wg.Wait()
	if name.Describe().Objects[0].Name != "sysName" {
		t.Fatal("mutable metadata")
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := name.Read(t.Context()); !errors.Is(err, snmp.ErrClosed) {
		t.Fatal(err)
	}
}

func TestNetdiscoRuntimeLibrary(t *testing.T) {
	root := os.Getenv("MIB_INPUTS")
	if root == "" {
		t.Skip("MIB_INPUTS not provided")
	}
	rules, err := os.ReadFile("docs/arista-read.json")
	if err != nil {
		t.Fatal(err)
	}
	lib, err := snmp.LoadLibrary(t.Context(), snmp.LibraryConfig{
		FS:      os.DirFS(filepath.Join(root, "snmp-mibs-4065")),
		Modules: []string{"ARISTA-IF-MIB", "IEEE802171-CFM-MIB", "IEEE8021-SECY-MIB"},
		Rules:   rules,
	})
	if err != nil {
		t.Fatal(err)
	}
	r := fixtureMethods("EOS")
	r.values["1.3.6.1.2.1.1.2.0"] = snmp.Value{Kind: snmp.ObjectID, OID: "1.3.6.1.4.1.30065.1"}
	r.tables["1.3.6.1.4.1.30065.3.15.1.1.1.10"] = []snapshotCell{{"1", octets("link-flap")}}
	d, err := openClient(t, r, snmp.WithLibrary(lib)).Discover(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	m := resolve(t, d, "ports.disabled_reason")
	data, err := m.Read(t.Context())
	if err != nil || len(data.Data) != 1 || string(data.Data[0].Value.Value.Bytes) != "link-flap" || m.Describe().Schema.Index != "ifIndex" {
		t.Fatal(data, err)
	}
	if !slices.Contains(d.Methods().Names(), "ports.disabled_reason") {
		t.Fatal(d.Methods().Names())
	}
}

func TestMethodValidationAndProvenance(t *testing.T) {
	ctx := t.Context()
	_, err := snmp.LoadLibrary(ctx, snmp.LibraryConfig{Rules: []byte(`{"version":1,"rules":[{"id":"read","match":{},"methods":{"switching.forwarding":{"disabled":true}}}]}`)})
	if !errors.Is(err, snmp.ErrCatalogConflict) {
		t.Fatal("accepted shadowing of a derived projection", err)
	}
	r := fixtureMethods("C3550")
	r.values["1.3.6.1.2.1.1.2.0"] = snmp.Value{Kind: snmp.ObjectID, OID: ".1.3.6.1.4.1.99"}
	d := openClient(t, r).Device()
	for _, name := range []string{"system.object_id", "SNMPv2-MIB::sysObjectID"} {
		row, e := resolve(t, d, name).Read(ctx)
		if e != nil || len(row.Data) != 1 || row.Data[0].Raw.Value.OID != ".1.3.6.1.4.1.99" || row.Data[0].Value.Value.OID != "1.3.6.1.4.1.99" {
			t.Fatal(row, e)
		}
	}
	for _, name := range []string{"set_sysName", "1.3.6.1.4.1.32473.999.0", "IF-MIB::ifEntry.1", "Q-BRIDGE-MIB::dot1qTpFdbAddress", "UCD-SNMP-MIB::laLoadFloat"} {
		if _, e := d.Methods().Resolve(name); !errors.Is(e, snmp.ErrUnsupported) {
			t.Errorf("resolved %q: %v", name, e)
		}
	}
	if r.reads != 2 || len(r.walks) > 0 {
		t.Fatal("resolution performed device I/O")
	}
	table := resolve(t, d, "IF-MIB::ifTable")
	sample, err := table.Read(ctx)
	if err != nil || sample.Completion != snmp.Complete || len(sample.Data) < 2 {
		t.Fatal(sample, err)
	}
	check, err := resolve(t, d, "IF-MIB::ifName").Check(ctx)
	if err != nil || check.Completion != snmp.Complete || check.Observed || check.Rows != 0 {
		t.Fatal(check, err)
	}
}

func TestC1300MAUDuplex(t *testing.T) {
	r := fixtureMethods("Catalyst 1300 Series Managed Switch")
	root, err := snmp.DefaultCatalog().Resolve("MAU-MIB::ifMauType")
	if err != nil {
		t.Fatal(err)
	}
	r.tables[mauStatus] = []snapshotCell{{"1.3", integer(3)}}
	r.tables[root] = []snapshotCell{{"1.3", snmp.Value{Kind: snmp.ObjectID, OID: ".1.3.6.1.2.1.26.4.16"}}}
	d, err := openClient(t, r).Discover(t.Context())
	if err != nil || d.Profile().Driver != "layer3.c1300" {
		t.Fatal(err, d.Profile())
	}
	result, err := resolve(t, d, "ports.duplex").Read(t.Context())
	if err != nil || len(result.Data) != 1 || result.Data[0].Index != "1" || result.Data[0].SourceIndex != "1.3" || string(result.Data[0].Value.Value.Bytes) != "full" {
		t.Fatal(err, result)
	}
}
