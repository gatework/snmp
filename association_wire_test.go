package snmp_test

import (
	"errors"
	"slices"
	"testing"

	"github.com/gatework/snmp"
)

// A syntactically well-formed Counter32 can carry the expected enum number.
// It still cannot prove LLDP port identity, learning, link state or authorization.
func TestAttachmentRejectsCounterAsState(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		symbol snmp.Symbol
		index  snmp.Index
		value  int64
	}{
		{"IF-MIB::ifOperStatus", "1", 1},
		{"Q-BRIDGE-MIB::dot1qTpFdbStatus", "7.0.1.2.3.0.1", 3},
		{"LLDP-V2-MIB::lldpV2RemPortIdSubtype", "0.1.1.1", 3},
		{"CISCO-AUTH-FRAMEWORK-MIB::cafSessionStatus", "1.0.254", 6},
	} {
		t.Run(string(tc.symbol), func(t *testing.T) {
			t.Parallel()
			r := fixtureMethods("Cisco NX-OS demo")
			r.snapshotReader = endpointReader()
			resolve := func(sym snmp.Symbol) snmp.OID {
				oid, err := snmp.DefaultCatalog().Resolve(sym)
				if err != nil {
					t.Fatal(err)
				}
				return oid
			}
			isAuth := tc.symbol == "CISCO-AUTH-FRAMEWORK-MIB::cafSessionStatus"
			if isAuth {
				delete(r.tables, "1.3.111.2.802.1.1.13.1.4.1.1.6")
				r.tables[resolve("CISCO-AUTH-FRAMEWORK-MIB::cafSessionClientMacAddress")] = []snapshotCell{{tc.index, octets("\x00\x01\x02\x03\x00\x01")}}
			}
			c := openClient(t, r)
			d := c.Device()
			if isAuth {
				var err error
				d, err = c.Discover(t.Context())
				if err != nil {
					t.Fatal(err)
				}
			}
			lookup := func(v snmp.Value) (snmp.Location, error) {
				r.tables[resolve(tc.symbol)] = []snapshotCell{{tc.index, v}}
				s, err := d.Collect(t.Context(), snmp.CollectionQuery{Endpoints: &snmp.EndpointQuery{}})
				return s.Endpoints().LookupMAC([6]byte{0, 1, 2, 3, 0, 1}), err
			}
			loc, err := lookup(snmp.Value{Kind: snmp.Integer, BERType: 0x02, Int: tc.value})
			if err != nil || loc.Confirmed.State != snmp.Present || loc.Confirmed.Value != 1 {
				t.Fatalf("valid INTEGER did not establish control case: %v, %v", loc, err)
			}
			loc, err = lookup(snmp.Value{Kind: snmp.Unsigned, BERType: 0x41, Uint: uint64(tc.value)})
			if loc.Confirmed.State == snmp.Present || !errors.Is(err, snmp.ErrMalformed) || !slices.Contains(loc.Reasons, snmp.ReasonIncomplete) {
				t.Fatalf("accepted Counter32 in %s: confirmed=%+v reasons=%v err=%v", tc.symbol, loc.Confirmed, loc.Reasons, err)
			}
		})
	}
}

func TestMAUStatusOnly(t *testing.T) {
	t.Parallel()
	r := fixtureMethods("Catalyst 1300 Series Managed Switch")
	r.tables[mauStatus+".1"] = []snapshotCell{{"3", integer(3)}}
	q := snmp.MethodQuery{Name: "ports.mau_duplex", Exact: "1"}
	s, err := openClient(t, r).Device().Collect(t.Context(), snmp.CollectionQuery{Methods: []snmp.MethodQuery{q}})
	rows, ok := s.Method(q)
	if err != nil || !ok || len(rows.Data) != 1 {
		t.Fatalf("missing status observation: %+v, %v, walks=%v", rows, err, r.walks)
	}
	row := rows.Data[0]
	if row.Value.State == snmp.Present || row.Index != "1" || row.SourceIndex != "1.3" || len(row.Inputs) != 2 ||
		row.Inputs[0].Raw.State != snmp.Absent || row.Inputs[1].Index != "1.3" || row.Inputs[1].Raw.Value.Int != 3 {
		t.Fatalf("%+v", row)
	}
}

func TestAttachmentConflictingLLDPCapabilities(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name      string
		supported string
		confirmed bool
	}{
		{"station", "\x01\x00", true},
		{"bridge", "\x20\x00", false},
		{"bridge and station", "\x21\x00", false},
		{"station and MAC relay", "\x01\x20", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := endpointReader()
			r.tables["1.3.111.2.802.1.1.13.1.4.1.1.12"] = []snapshotCell{{"0.1.1.1", octets(tc.supported)}}
			s, err := openClient(t, r).Device().Collect(t.Context(), snmp.CollectionQuery{Endpoints: &snmp.EndpointQuery{}})
			if err != nil {
				t.Fatal(err)
			}
			loc := s.Endpoints().LookupMAC([6]byte{0, 1, 2, 3, 0, 1})
			if len(loc.Candidates) != 1 || len(loc.Neighbors) != 1 || string(loc.Neighbors[0].Capabilities.Value) != tc.supported {
				t.Fatal(loc)
			}
			c := loc.Candidates[0]
			if (loc.Confirmed.State == snmp.Present) != tc.confirmed || slices.Contains(c.Evidence, snmp.ReasonStation) != tc.confirmed || slices.Contains(c.Barriers, snmp.ReasonConflict) == tc.confirmed {
				t.Fatalf("confirmation=%v evidence=%v barriers=%v", loc.Confirmed, c.Evidence, c.Barriers)
			}
		})
	}
}
