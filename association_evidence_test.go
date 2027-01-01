package snmp_test

import (
	"errors"
	"slices"
	"testing"

	"github.com/gatework/snmp"
)

const (
	mauTypes   snmp.OID = "1.3.6.1.2.1.26.2.1.1.3"
	mauStatus  snmp.OID = "1.3.6.1.2.1.26.2.1.1.4"
	destMAC    snmp.OID = "1.3.111.2.802.1.1.13.1.1.9.1.2"
	nearestMAC          = "\x01\x80\xc2\x00\x00\x0e"
)

func TestOperatingMAU(t *testing.T) {
	t.Parallel()
	half := snmp.Value{Kind: snmp.ObjectID, OID: "1.3.6.1.2.1.26.4.15"}
	full := snmp.Value{Kind: snmp.ObjectID, OID: "1.3.6.1.2.1.26.4.16"}
	for _, tc := range []struct {
		name     string
		statuses []snapshotCell
		partial  snmp.OID
		selected snmp.Index
	}{
		{"standby", []snapshotCell{{"1.1", integer(4)}, {"1.3", integer(3)}}, "", "1.3"},
		{"shutdown", []snapshotCell{{"1.1", integer(3)}, {"1.3", integer(5)}}, "", "1.1"},
		{"two_operational", []snapshotCell{{"1.1", integer(3)}, {"1.3", integer(3)}}, "", ""},
		{"missing", []snapshotCell{{"1.1", integer(3)}}, "", ""},
		{"unknown", []snapshotCell{{"1.1", integer(2)}, {"1.3", integer(3)}}, "", ""},
		{"status_only_active", []snapshotCell{{"1.1", integer(3)}, {"1.2", integer(3)}, {"1.3", integer(4)}}, "", ""},
		{"partial", []snapshotCell{{"1.1", integer(3)}, {"1.3", integer(4)}}, mauStatus, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := fixtureMethods("Catalyst 1300 Series Managed Switch")
			r.tables[mauTypes] = []snapshotCell{{"1.1", half}, {"1.3", full}}
			r.tables[mauStatus] = tc.statuses
			r.partial = tc.partial
			d, err := openClient(t, r).Discover(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			q := snmp.MethodQuery{Name: "ports.duplex"}
			s, err := d.Collect(t.Context(), snmp.CollectionQuery{Ports: &snmp.PortQuery{State: true}, Methods: []snmp.MethodQuery{q}})
			if tc.partial == "" && err != nil || tc.partial != "" && !errors.Is(err, snmp.ErrIncomplete) {
				t.Fatal(err)
			}
			rows, ok := s.Method(q)
			port, found := s.Ports().Observation(1)
			if !ok || !found || len(rows.Data) != 1 || rows.Data[0].Index != "1" {
				t.Fatal(rows, port)
			}
			row := rows.Data[0]
			if len(row.Inputs) < 4 || row.Inputs[0].Index != "1.1" || row.Inputs[0].Raw.Value.OID != half.OID ||
				row.Inputs[1].Symbol != "MAU-MIB::ifMauStatus" || row.Inputs[1].Raw.Value.Int != tc.statuses[0].v.Int {
				t.Fatal(row.Inputs)
			}
			if tc.name == "missing" && row.Inputs[3].Raw.State != snmp.Absent {
				t.Fatal(row.Inputs)
			}
			row.Inputs[0].Raw.Value.OID = ""
			again, _ := s.Method(q)
			if again.Data[0].Inputs[0].Raw.Value.OID != half.OID {
				t.Fatal("mutated evidence")
			}
			duplex := port.State.Data.Duplex
			if row.SourceIndex != tc.selected || row.Value.State != duplex.State || (tc.selected != "") != (duplex.State == snmp.Present) || string(row.Value.Value.Bytes) != string(duplex.Value) {
				t.Fatal(row, duplex)
			}
			if tc.selected == "1.3" && duplex.Value != snmp.FullDuplex || tc.selected == "1.1" && duplex.Value != snmp.HalfDuplex {
				t.Fatal(duplex)
			}
		})
	}
}

func TestMAUExactCoverage(t *testing.T) {
	t.Parallel()
	r := fixtureMethods("Catalyst 1300 Series Managed Switch")
	r.tables[mauTypes+".1"] = []snapshotCell{{"3", snmp.Value{Kind: snmp.ObjectID, OID: "1.3.6.1.2.1.26.4.16"}}}
	r.tables[mauStatus+".1"] = []snapshotCell{{"3", integer(4)}}
	d, err := openClient(t, r).Discover(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	s, err := d.Collect(t.Context(), snmp.CollectionQuery{Methods: []snmp.MethodQuery{{Name: "ports.mau_duplex", Exact: "1"}}})
	if err != nil {
		t.Fatal(err)
	}
	method := slices.Collect(s.MethodResults())[0]
	if objects := method.Descriptor.Objects; len(objects) != 2 || objects[0].Name != "ifMauType" || objects[1].Name != "ifMauStatus" {
		t.Fatal(objects)
	}
	if len(r.walks) != 2 || r.walks[mauTypes+".1"] != 1 || r.walks[mauStatus+".1"] != 1 || method.PresentCount() != 0 || len(method.Attempts) != 3 || method.Attempts[1].Symbol != "MAU-MIB::ifMauStatus" {
		t.Fatal(method, r.walks)
	}
}

func TestLLDPAgentEvidence(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		dest    []snapshotCell
		confirm bool
	}{
		{"nearest", []snapshotCell{{"1", octets(nearestMAC)}}, true},
		{"other", []snapshotCell{{"1", octets("\x01\x80\xc2\x00\x00\x03")}}, false},
		{"unlisted", []snapshotCell{{"2", octets(nearestMAC)}}, false},
		{"missing", nil, false},
		{"ambiguous", []snapshotCell{{"1", octets(nearestMAC)}, {"2", octets(nearestMAC)}}, false},
		{"partial", []snapshotCell{{"1", octets(nearestMAC)}}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := endpointReader()
			r.tables[destMAC] = tc.dest
			if tc.name == "partial" {
				r.partial = destMAC
			}
			d := openClient(t, r).Device()
			s, err := d.Collect(t.Context(), snmp.CollectionQuery{Endpoints: &snmp.EndpointQuery{}})
			if tc.name == "partial" || tc.name == "ambiguous" {
				if !errors.Is(err, snmp.ErrIncomplete) {
					t.Fatal(err)
				}
			} else if err != nil {
				t.Fatal(err)
			}
			mac := [6]byte{0, 1, 2, 3, 0, 1}
			location := s.Endpoints().LookupMAC(mac)
			if len(location.Neighbors) != 1 || (location.Confirmed.State == snmp.Present) != tc.confirm {
				t.Fatal(location)
			}
			nearest := location.Neighbors[0].NearestBridge
			if nearest.Value != tc.confirm || (nearest.State == snmp.Present) != (tc.confirm || tc.name == "other") {
				t.Fatal(nearest)
			}
		})
	}
}

func TestPortLookupAfterAging(t *testing.T) {
	t.Parallel()
	r := endpointReader()
	r.tables[destMAC] = []snapshotCell{{"1", octets(nearestMAC)}}
	delete(r.tables, "1.3.6.1.2.1.17.7.1.2.2.1.2")
	s, err := openClient(t, r).Device().Collect(t.Context(), snmp.CollectionQuery{Endpoints: &snmp.EndpointQuery{}})
	if err != nil {
		t.Fatal(err)
	}
	rows := s.Endpoints().LookupPort(1)
	if len(rows) != 1 || rows[0].Confirmed.State == snmp.Present || len(rows[0].Neighbors) != 1 || !slices.Equal(rows[0].Reasons, []snmp.LocationReason{snmp.ReasonNotLearned}) || len(s.Endpoints().LookupPort(101)) != 0 {
		t.Fatal(rows)
	}
}

func TestPortLookupAuthorization(t *testing.T) {
	t.Parallel()
	r := fixtureMethods("Cisco NX-OS demo")
	r.snapshotReader = endpointReader()
	mac := octets("\x00\x01\x02\x03\x00\x01")
	for name, value := range map[string]snmp.Value{"cafSessionClientMacAddress": mac, "cafSessionStatus": integer(6)} {
		obj, ok := snmp.DefaultCatalog().Lookup(snmp.Symbol("CISCO-AUTH-FRAMEWORK-MIB::" + name))
		if !ok {
			t.Fatal(name)
		}
		r.tables[snmp.OID(obj.OID)] = []snapshotCell{{"1.0.254", value}, {"2.0.254", value}, {"2.0.255", value}}
	}
	d, err := openClient(t, r).Discover(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	s, err := d.Collect(t.Context(), snmp.CollectionQuery{Endpoints: &snmp.EndpointQuery{}})
	if err != nil {
		t.Fatal(err)
	}
	first, second := s.Endpoints().LookupPort(1), s.Endpoints().LookupPort(2)
	if len(first) != 1 || len(second) != 2 || second[1].MAC != first[0].MAC || len(second[1].Sessions) != 3 || second[1].Confirmed.State == snmp.Present {
		t.Fatal(first, second, d.Profile())
	}
}

func TestIdentityConflictBlocksAttachment(t *testing.T) {
	t.Parallel()
	r := fixtureMethods("Cisco NX-OS demo")
	r.snapshotReader = endpointReader()
	r.values["1.3.6.1.2.1.1.2.0"] = snmp.Value{Kind: snmp.ObjectID, OID: "1.3.6.1.4.1.2011.1"}
	d, err := openClient(t, r).Discover(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	s, err := d.Collect(t.Context(), snmp.CollectionQuery{Endpoints: &snmp.EndpointQuery{}})
	if err != nil {
		t.Fatal(err)
	}
	location := s.Endpoints().LookupMAC([6]byte{0, 1, 2, 3, 0, 1})
	if location.Confirmed.State == snmp.Present || !slices.Equal(location.Reasons, []snmp.LocationReason{snmp.ReasonIdentityConflict}) {
		t.Fatal(location)
	}
}

func TestMAUInvalidEvidenceDetached(t *testing.T) {
	t.Parallel()
	r := fixtureMethods("Catalyst 1300 Series Managed Switch")
	r.tables[mauTypes] = []snapshotCell{{"1.1", snmp.Value{Kind: snmp.ObjectID, OID: "1.3.6.1.2.1.26.4.16"}}}
	r.tables[mauStatus] = []snapshotCell{{"1.1", octets("bad")}}
	q := snmp.MethodQuery{Name: "ports.mau_duplex"}
	s, err := openClient(t, r).Device().Collect(t.Context(), snmp.CollectionQuery{Methods: []snmp.MethodQuery{q}})
	if !errors.Is(err, snmp.ErrMalformed) {
		t.Fatal(err)
	}
	for range 2 {
		rows, ok := s.Method(q)
		if !ok || len(rows.Data) != 1 || rows.Data[0].Value.State == snmp.Present || len(rows.Data[0].Inputs) != 2 {
			t.Fatal(rows)
		}
		input := rows.Data[0].Inputs[1]
		if input.Raw.State != snmp.Invalid || string(input.Raw.Value.Bytes) != "bad" {
			t.Fatal(input)
		}
		input.Raw.Value.Bytes[0] = 'x'
	}
}
