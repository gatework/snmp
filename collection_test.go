package snmp_test

import (
	"context"
	"errors"
	"maps"
	"net/netip"
	"slices"
	"testing"

	"github.com/gatework/snmp"
)

func endpointReader() *snapshotReader {
	r := newSnapshotReader(2)
	r.tables[remoteChassis] = nil
	r.tables[destMAC] = []snapshotCell{{"1", octets(nearestMAC)}}
	r.tables["1.3.6.1.2.1.2.2.1.8"] = []snapshotCell{{"1", integer(1)}, {"2", integer(1)}}
	r.tables["1.3.6.1.2.1.2.2.1.6"] = []snapshotCell{{"1", octets("abcdef")}}
	r.tables["1.3.6.1.2.1.17.7.1.2.2.1.3"] = []snapshotCell{{"7.0.1.2.3.0.1", integer(3)}, {"7.0.1.2.3.0.2", integer(3)}}
	r.tables["1.3.6.1.2.1.4.22.1.2"] = []snapshotCell{{"101.192.0.2.1", octets("\x00\x01\x02\x03\x00\x01")}}
	r.tables["1.3.6.1.2.1.31.1.1.1.18"] = []snapshotCell{{"1", octets(" raw ")}, {"2", octets(" raw ")}}
	const base = "1.3.111.2.802.1.1.13.1.4.1.1."
	for col, v := range map[string]snmp.Value{"6": octets("peer"), "7": integer(3), "8": octets("\x00\x01\x02\x03\x00\x01"), "13": octets("\x01\x00")} {
		r.tables[snmp.OID(base+col)] = []snapshotCell{{"0.1.1.1", v}}
	}
	return r
}

func TestCollectIndependentEvidence(t *testing.T) {
	r := endpointReader()
	c := openClient(t, r)
	d := c.Device()
	if _, err := d.Collect(t.Context(), snmp.CollectionQuery{}); err != nil || len(r.walks) != 0 {
		t.Fatal(err, r.walks)
	}
	s, err := d.Collect(t.Context(), snmp.CollectionQuery{Endpoints: &snmp.EndpointQuery{}, Learning: &snmp.LearningQuery{}, Bindings: &snmp.BindingQuery{}})
	if err != nil {
		t.Fatal(err)
	}
	if err = c.Close(); err != nil {
		t.Fatal(err)
	}
	before := maps.Clone(r.walks)
	for k, n := range before {
		if n != 1 {
			t.Errorf("repeated walk %s x%d", k, n)
		}
	}
	if len(s.Ports().LookupKey(" raw ").Data) != 2 || len(s.Ports().LookupKey("raw").Data) != 0 {
		t.Fatal("raw name lost")
	}
	for range 2 {
		ip := s.Endpoints().LookupIP(netip.MustParseAddr("192.0.2.1"))
		if ip.Confirmed.Value != 1 || len(ip.Locations) != 1 || ip.Bindings.Data[0].Interface != 101 {
			t.Fatalf("location %+v, neighbors %+v", ip, s.Ports().Neighbors())
		}
		ip.Bindings.Data[0].PhysicalAddress.Value[2] = 255
		row, _ := s.Ports().Observation(1)
		if string(row.State.Data.PhysicalAddress.Value) != "abcdef" {
			t.Fatal("snapshot mutation")
		}
		row.State.Data.PhysicalAddress.Value[0] = 'z'
		row.Neighbors.Data[0].PortID.Value[0] = 255
		if len(s.Endpoints().LookupPort(1)) != 1 || len(s.Learning().Database(7).Data) != 2 || len(slices.Collect(s.Bindings().Sources())) < 3 {
			t.Fatal("missing index")
		}
	}
	if !maps.Equal(before, r.walks) {
		t.Fatal("lookup touched reader")
	}
}

func TestCollectPartialAndAmbiguous(t *testing.T) {
	r := endpointReader()
	oid := snmp.OID("1.3.6.1.2.1.4.22.1.2")
	r.tables[oid] = append(r.tables[oid], snapshotCell{"102.192.0.2.1", octets("\x00\x01\x02\x03\x00\x02")})
	r.partial = oid
	d := openClient(t, r).Device()
	s, err := d.Collect(t.Context(), snmp.CollectionQuery{Endpoints: &snmp.EndpointQuery{}})
	ip := s.Endpoints().LookupIP(netip.MustParseAddr("192.0.2.1"))
	if !errors.Is(err, snmp.ErrIncomplete) || len(ip.Locations) != 2 || ip.Confirmed.State != snmp.Unknown || !slices.Contains(ip.Reasons, snmp.ReasonAmbiguousIP) {
		t.Fatal(ip, err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err = d.Collect(ctx, snmp.CollectionQuery{Inventory: &snmp.InventoryQuery{}}); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

func TestScopeResultsRequireSuccessfulProvider(t *testing.T) {
	ctx := t.Context()
	for _, failure := range []bool{false, true} {
		current, alternate := newSnapshotReader(1), newSnapshotReader(1)
		alternate.tables["1.3.6.1.2.1.2.2.1.2"] = []snapshotCell{{"1", octets("other")}}
		scope := snmp.Scope{Kind: snmp.VRFScope, Name: "blue"}
		provider := func(_ context.Context, _ snmp.ContextSpec, use func(snmp.ScopeBinding) error) error {
			if err := use(snmp.ScopeBinding{Reader: alternate, ProtocolContext: "blue", Version: snmp.Version3}); err != nil {
				return err
			}
			if failure {
				return snmp.ErrMalformed
			}
			return nil
		}
		c := openClient(t, current, snmp.WithContextProvider(provider))
		s, err := c.Device().Collect(ctx, snmp.CollectionQuery{Ports: &snmp.PortQuery{}, Scopes: []snmp.Scope{scope}})
		if failure != errors.Is(err, snmp.ErrMalformed) {
			t.Fatal(err)
		}
		views := slices.Collect(s.Scopes())
		if len(views) != 1 || views[0].Scope() != scope || len(s.Ports().LookupKey("eth1").Data) != 1 {
			t.Fatal(views)
		}
		row, ok := views[0].Ports().Lookup(1)
		if ok == failure || ok && row.Description.Value != "other" {
			t.Fatal(row, ok)
		}
		for _, snapshot := range []*snmp.CollectionSnapshot{s, views[0]} {
			page, err := snapshot.CollectionReport().Page(snmp.PageRequest{Device: "edge", Snapshot: "one"})
			if err != nil || failure != (page.Completion == "partial") {
				t.Fatal(page, err)
			}
		}
	}
}

func TestLinkLocalBindingsOnSeparateInterfaces(t *testing.T) {
	r := endpointReader()
	const phy = "1.3.6.1.2.1.4.35.1.4"
	const ip = ".2.16.254.128.0.0.0.0.0.0.0.0.0.0.0.0.0.1"
	mac := octets("\x00\x01\x02\x03\x00\x01")
	r.tables[phy] = []snapshotCell{{"10" + ip, mac}, {"20" + ip, mac}}
	s, err := openClient(t, r).Device().Collect(t.Context(), snmp.CollectionQuery{Endpoints: &snmp.EndpointQuery{}})
	if err != nil {
		t.Fatal(err)
	}
	got := s.Endpoints().LookupIP(netip.MustParseAddr("fe80::1"))
	if got.Confirmed.State != snmp.Unknown || len(got.Locations) != 1 || !slices.Contains(got.Reasons, snmp.ReasonAmbiguousIP) {
		t.Fatal(got)
	}
}

func TestUnresolvedNeighborsRemainVisible(t *testing.T) {
	r := newSnapshotReader(1)
	delete(r.tables, indexColumn)
	delete(r.tables, "1.3.6.1.2.1.2.2.1.2")
	rows, err := openClient(t, r).Device().Ports().Snapshot(t.Context(), snmp.PortQuery{Neighbors: true})
	peers := rows.Data.Neighbors()
	if err != nil || len(peers.Data) != 1 || !peers.Data[0].Inferred || rows.Data.Len() != 0 {
		t.Fatal(rows, peers, err)
	}
}

func TestCompetingLLDPStations(t *testing.T) {
	r := endpointReader()
	for _, col := range []string{"6", "7", "8", "13"} {
		oid := snmp.OID("1.3.111.2.802.1.1.13.1.4.1.1." + col)
		r.tables[oid] = append(r.tables[oid], snapshotCell{"0.2.1.1", r.tables[oid][0].v})
	}
	s, err := openClient(t, r).Device().Collect(t.Context(), snmp.CollectionQuery{Endpoints: &snmp.EndpointQuery{MACOnly: true}})
	if err != nil {
		t.Fatal(err)
	}
	loc := s.Endpoints().LookupMAC([6]byte{0, 1, 2, 3, 0, 1})
	if len(loc.Neighbors) != 2 || loc.Confirmed.State == snmp.Present || !slices.Contains(loc.Reasons, snmp.ReasonOtherNeighbor) {
		t.Fatal(loc)
	}
	report, err := s.LocateIPReport(netip.MustParseAddr("192.0.2.1")).Page(snmp.PageRequest{Device: "edge", Snapshot: "one"})
	if err != nil || report.Completion != "unverified" || len(slices.Collect(s.Bindings().Sources())) != 0 {
		t.Fatal(report, err)
	}
}
