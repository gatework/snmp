package snmp_test

import (
	"errors"
	"slices"
	"testing"

	"github.com/gatework/snmp"
)

const (
	portIngress       snmp.OID = "1.3.6.1.2.1.17.7.1.4.5.1.1"
	portEgress        snmp.OID = "1.3.6.1.2.1.17.7.1.4.2.1.4"
	portUntagged      snmp.OID = "1.3.6.1.2.1.17.7.1.4.2.1.5"
	portBridgeMapping snmp.OID = "1.3.6.1.2.1.17.1.4.1.2"
	portInterfaceType snmp.OID = "1.3.6.1.2.1.2.2.1.3"
)

func collectSwitchingEvidence(t *testing.T, r *snapshotReader, stack bool) (snmp.PortRole, snmp.Location, error) {
	t.Helper()
	d := openClient(t, r).Device()
	query := snmp.CollectionQuery{Endpoints: &snmp.EndpointQuery{MACOnly: true}}
	if stack {
		query.Ports = &snmp.PortQuery{Stack: true}
	}
	snapshot, err := d.Collect(t.Context(), query)
	e := snapshot.Endpoints()
	role, ok := e.Role(1)
	if !ok {
		t.Fatal("missing port", err)
	}
	got := e.LookupMAC([6]byte{0, 1, 2, 3, 0, 1})
	if len(got.Candidates) != 1 {
		t.Fatal(got, err)
	}
	for root, n := range r.walks {
		if n > 1 {
			t.Errorf("%s walked %d times", root, n)
		}
	}
	return role, got, err
}

// Port 1 learns the station in VLAN 100. Its PVID is independent of the
// current egress table, which may carry only the unrelated second port.
func TestEndpointIngressEvidence(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name                                  string
		pvid                                  int64
		egress, alias, interrupted, confirmed bool
	}{
		{"empty egress", 200, false, false, false, false},
		{"unrelated egress", 200, true, false, false, false},
		{"ambiguous bridge map", 200, true, true, false, false},
		{"incomplete ingress", 100, true, false, true, false},
		{"matching ingress", 100, true, false, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := endpointReader()
			r.tables[portIngress] = []snapshotCell{{"1", integer(tc.pvid)}, {"2", integer(100)}}
			if tc.egress {
				r.tables[portEgress] = []snapshotCell{{"0.100", octets("\x40")}}
				r.tables[portUntagged] = []snapshotCell{{"0.100", octets("\x40")}}
			}
			if tc.alias {
				r.tables[portBridgeMapping] = []snapshotCell{{"1", integer(1)}, {"2", integer(1)}}
			}
			if tc.interrupted {
				r.partial = portIngress
			}
			role, loc, err := collectSwitchingEvidence(t, r, false)
			if r.walks[portIngress] != 1 || (loc.Confirmed.State == snmp.Present) != tc.confirmed {
				t.Fatal(role, loc, err)
			}
			if tc.alias {
				if !errors.Is(err, snmp.ErrMalformed) || role.PVID.State != snmp.Invalid {
					t.Fatal(role, loc, err)
				}
			} else if tc.interrupted {
				if !errors.Is(err, snmp.ErrIncomplete) || !slices.Contains(loc.Reasons, snmp.ReasonIncomplete) {
					t.Fatal(loc, err)
				}
			} else if err != nil || role.PVID.State != snmp.Present || int64(role.PVID.Value) != tc.pvid || !tc.confirmed && !slices.Contains(loc.Candidates[0].Barriers, snmp.ReasonConflict) {
				t.Fatal(role, loc, err)
			}
		})
	}
}

func TestEndpointAggregateEvidence(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"logical aggregate", "active member", "stack requested", "interrupted stack", "inactive member"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r := endpointReader()
			r.tables[portInterfaceType] = []snapshotCell{{"1", integer(6)}, {"2", integer(161)}}
			if name == "logical aggregate" {
				r.tables[portInterfaceType][0].v = integer(161)
			} else {
				// A zero attachment row for an unrelated port must not
				// suppress an active stack edge on this member.
				root, e := openClient(t, r).Device().Catalog().Resolve("IEEE8023-LAG-MIB::dot3adAggPortAttachedAggID")
				if e != nil {
					t.Fatal(e)
				}
				r.tables[root] = []snapshotCell{{"2", integer(0)}}
				r.tables[stackColumn] = []snapshotCell{{"2.1", integer(1)}}
				if name == "inactive member" {
					r.tables[stackColumn][0].v = integer(2)
				}
				if name == "interrupted stack" {
					r.partial = stackColumn
					r.tables[stackColumn] = nil
				}
			}
			role, loc, err := collectSwitchingEvidence(t, r, name == "stack requested")
			switch name {
			case "interrupted stack":
				if !errors.Is(err, snmp.ErrIncomplete) || loc.Confirmed.State == snmp.Present || !slices.Contains(loc.Reasons, snmp.ReasonIncomplete) {
					t.Fatal(role, loc, err)
				}
			case "inactive member":
				if err != nil || role.Aggregated || loc.Confirmed.Value != 1 {
					t.Fatal(role, loc, err)
				}
			default:
				if err != nil || !role.Aggregated || loc.Confirmed.State == snmp.Present || !slices.Contains(loc.Candidates[0].Barriers, snmp.ReasonAggregate) {
					t.Fatal(role, loc, err)
				}
			}
		})
	}
}
