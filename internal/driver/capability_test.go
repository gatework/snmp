package driver

import (
	"context"
	"errors"
	"math"
	"slices"
	"testing"
	"time"

	"github.com/gatework/snmp/internal/inventory"
)

// A fixture describes complete, otherwise empty tables unless a status
// overrides coverage. The system identity comes from the fixed device observations.
type capRecord struct {
	symbol Symbol
	index  Index
	value  Value
}

func capClient(t *testing.T, class string, status map[Symbol]Completion, records ...capRecord) *Client {
	t.Helper()
	columns := make(map[OID]Completion)
	for _, o := range fixtureObjects() {
		columns[o.OID] = Complete
	}
	for _, s := range []Symbol{ifIndex, ifName, ifDescr, ifAlias, dot1dBasePortIfIndex, dot1qVLANFdbID} {
		o, err := standard.Resolve(s)
		if err != nil {
			t.Fatal(err)
		}
		columns[o] = Complete
	}
	for s, st := range status {
		o, err := standard.Resolve(s)
		if err != nil {
			t.Fatal(err)
		}
		columns[o] = st
	}
	if class != "" {
		for _, x := range readGolden(t).Identities {
			if x.Expected != class {
				continue
			}
			records = append(records,
				capRecord{"SNMPv2-MIB::sysDescr", "", capText(x.Description)},
				capRecord{"SNMPv2-MIB::sysObjectID", "", Value{Kind: ObjectID, OID: x.ID}},
				capRecord{"SNMPv2-MIB::sysUpTime", "", capUint(0)},
				capRecord{"SNMPv2-MIB::sysName", "", capText("fixture")},
				capRecord{"SNMPv2-MIB::sysServices", "", capUint(uint64(x.Services))})
			break
		}
	}
	var bindings []VarBind
	for _, r := range records {
		oid, err := standard.Resolve(r.symbol)
		if err != nil {
			t.Fatal(err)
		}
		if r.index != "" {
			oid += "." + OID(r.index)
		}
		bindings = append(bindings, VarBind{OID: oid, Value: r.value})
	}
	replay, err := NewReplay(bindings, columns, time.Unix(10, 0))
	if err != nil {
		t.Fatal(err)
	}
	client, err := New(replay)
	if err != nil {
		t.Fatal(err)
	}
	if class != "" {
		p, err := client.Discover(t.Context())
		if err != nil || p.Driver != class {
			t.Fatalf("discover %s: %+v %v", class, p, err)
		}
	}
	return client
}

func capUint(n uint64) Value   { return Value{Kind: Unsigned, Uint: n} }
func capText(s string) Value   { return Value{Kind: Octets, Bytes: []byte(s)} }
func capBytes(b ...byte) Value { return Value{Kind: Octets, Bytes: b} }

func TestCapabilityRoots(t *testing.T) {
	for _, tc := range []struct {
		sym  Symbol
		want OID
	}{
		{"LLDP-MIB::lldpRemChassisId", "1.0.8802.1.1.2.1.4.1.1.5"},
		{"IF-MIB::ifName", "1.3.6.1.2.1.31.1.1.1.1"},
		{"Q-BRIDGE-MIB::dot1qVlanStatus", "1.3.6.1.2.1.17.7.1.4.2.1.6"},
		{"TPLINK-DOT1Q-VLAN-MIB::dot1qVlanDescription", "1.3.6.1.4.1.11863.6.14.1.2.1.1.2"},
		{"ENTITY-SENSOR-MIB::entPhySensorValue", "1.3.6.1.2.1.99.1.1.1.4"},
		{"ENTITY-MIB::entPhysicalSerialNum", "1.3.6.1.2.1.47.1.1.1.1.11"},
		{"IP-FORWARD-MIB::inetCidrRouteIfIndex", "1.3.6.1.2.1.4.24.7.1.7"},
		{"IP-MIB::ipNetToPhysicalPhysAddress", "1.3.6.1.2.1.4.35.1.4"},
		{"IF-MIB::ifCounterDiscontinuityTime", "1.3.6.1.2.1.31.1.1.1.19"},
	} {
		got, err := standard.Resolve(tc.sym)
		if err != nil || got != tc.want {
			t.Errorf("%s = %s, want %s, err %v", tc.sym, got, tc.want, err)
		}
	}
}

func TestCapabilityEntitiesAndHealth(t *testing.T) {
	c := capClient(t, "", nil,
		capRecord{entPhysicalClass, "2", capUint(3)},
		capRecord{entPhysicalClass, "10", capUint(3)},
		capRecord{entPhysicalClass, "44", capUint(10)},
		capRecord{entPhysicalSerialNum, "2", capText("serial-2")},
		capRecord{entPhysicalDescr, "10", capText("serial#: X10")},
		capRecord{entPhysicalContainedIn, "44", capUint(10)},
		capRecord{entAliasMappingIdentifier, "44.0", Value{Kind: ObjectID, OID: "1.3.6.1.2.1.2.2.1.1.21"}},
		capRecord{entAliasMappingIdentifier, "44.8", Value{Kind: ObjectID, OID: "1.3.6.1.2.1.2.2.1.1.22"}},
		capRecord{entAliasMappingIdentifier, "44.9", Value{Kind: ObjectID, OID: "1.3.6.1.2.1.2.2.1.12.21"}},
		capRecord{entPhySensorValue, "99", Value{Kind: Integer, Int: -102}},
		capRecord{entPhySensorPrecision, "99", Value{Kind: Integer, Int: 1}},
		capRecord{entPhySensorType, "99", capUint(8)},
		capRecord{entPhySensorUnitsDisplay, "99", capText("C")})
	entities, err := c.Entities(t.Context())
	if err != nil || entities.Completion != Complete || len(entities.Data) != 3 {
		t.Fatal(entities, err)
	}
	if got := inventory.ChassisSerial(entities.Data); got.State != Present || got.Value != "serial-2" {
		t.Fatal(got)
	}
	if entities.Data[0].ID != 2 || !slices.Equal(entities.Data[2].Aliases, []EntityAlias{{Logical: 0, Interface: 21}, {Logical: 8, Interface: 22}}) {
		t.Fatal(entities.Data)
	}
	sensors, err := c.Health(t.Context())
	if err != nil || len(sensors.Data) != 1 || sensors.Data[0].Value.Value != -102 || sensors.Data[0].Units.Value != "C" {
		t.Fatal(sensors, err)
	}
}

func TestCapabilityCounters(t *testing.T) {
	records := []capRecord{
		{ifIndex, "3", capUint(3)}, {ifIndex, "7", capUint(7)},
		{ifOperStatus, "3", capUint(7)}, {ifAdminStatus, "3", capUint(1)}, {ifPhysAddress, "3", capBytes()},
		{ifHCInOctets, "7", capUint(math.MaxUint64)}, {ifInOctets, "7", capUint(2)},
		{ifInOctets, "3", capUint(0)}, {ifHCOutOctets, "3", capUint(0)}, {ifOutOctets, "3", capUint(12)},
		{ifCounterDiscontinuityTime, "3", capUint(9)},
	}
	c := capClient(t, "", nil, records...)
	states, err := c.PortStates(t.Context())
	if err != nil || len(states.Data) != 2 || states.Data[0].PhysicalAddress.State != Present || states.Data[0].OperStatus.Value != 7 || states.Data[1].AdminStatus.State != Absent {
		t.Fatal(states, err)
	}
	s, err := c.Counters(t.Context())
	if err != nil || len(s.Data) != 2 || !s.ObservedAt.Equal(time.Unix(10, 0)) {
		t.Fatal(s, err)
	}
	a, b := s.Data[0], s.Data[1]
	if a.In.Octets.State != Present || a.In.Octets.Value != (Counter{Width: 32}) || a.Out.Octets.Value != (Counter{Width: 64}) || a.DiscontinuityTicks.Value != 9 || b.In.Octets.Value != (Counter{Value: math.MaxUint64, Width: 64}) {
		t.Fatal(a, b)
	}
	only, err := c.Counters(t.Context(), 7, 7)
	if err != nil || len(only.Data) != 1 || only.Data[0].Index != 7 {
		t.Fatal(only, err)
	}
	if _, err = c.Counters(t.Context(), 0); !errors.Is(err, ErrMalformed) {
		t.Fatal(err)
	}
	c = capClient(t, "", map[Symbol]Completion{ifHCInOctets: Partial}, records...)
	s, err = c.Counters(t.Context())
	if !errors.Is(err, ErrIncomplete) || s.Completion != Partial || s.Data[0].In.Octets.State != Unknown {
		t.Fatal(s, err)
	}
}

func TestCapabilityIncompleteAndInvalid(t *testing.T) {
	c := capClient(t, "", map[Symbol]Completion{entPhysicalClass: Unverified})
	s, err := c.Entities(t.Context())
	if !errors.Is(err, ErrOfflineMiss) || s.Completion != Unverified {
		t.Fatal(s, err)
	}
	c = capClient(t, "", map[Symbol]Completion{entPhysicalClass: Unsupported})
	s, err = c.Entities(t.Context())
	if !errors.Is(err, ErrUnsupported) || s.Completion != Unsupported {
		t.Fatal(s, err)
	}
	c = capClient(t, "", nil, capRecord{entPhysicalClass, "1", capUint(3)}, capRecord{entPhysicalClass, "2.3", capUint(9)}, capRecord{entPhysicalSerialNum, "1", capUint(2)})
	s, err = c.Entities(t.Context())
	if !errors.Is(err, ErrMalformed) || !errors.Is(err, ErrIncomplete) || s.Completion != Partial || len(s.Data) != 1 || s.Data[0].Serial.State != Invalid {
		t.Fatal(s, err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := c.Entities(ctx); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}
