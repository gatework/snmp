package snmp_test

import (
	"errors"
	"testing"
	"time"

	"github.com/gatework/snmp"
)

func TestChassisComponentsPublishedView(t *testing.T) {
	const (
		serial   snmp.Symbol = "F5-PLATFORM-STATS-MIB::serialNo"
		platform snmp.Index  = "8.112.108.97.116.102.111.114.109"
	)
	scopes := make(map[snmp.OID]snmp.Completion)
	catalog := snmp.DefaultCatalog()
	for _, name := range []snmp.Symbol{serial, "F5-PLATFORM-STATS-MIB::model", "F5-PLATFORM-STATS-MIB::psuName", "F5-PLATFORM-STATS-MIB::diskName"} {
		root, err := catalog.Resolve(name)
		if err != nil {
			t.Fatal(err)
		}
		scopes[root] = snmp.Complete
	}
	root, err := catalog.Resolve(serial)
	if err != nil {
		t.Fatal(err)
	}
	replay, err := snmp.NewReplay([]snmp.VarBind{
		{OID: "1.3.6.1.2.1.1.1.0", Value: octets("Fixture")},
		{OID: "1.3.6.1.2.1.1.2.0", Value: snmp.Value{Kind: snmp.ObjectID, OID: "1.3.6.1.4.1.12276.999"}},
		{OID: "1.3.6.1.2.1.1.3.0", Value: snmp.Value{Kind: snmp.Unsigned, Uint: 42}},
		{OID: "1.3.6.1.2.1.1.5.0", Value: octets("lab")},
		{OID: "1.3.6.1.2.1.1.7.0", Value: integer(6)},
		{OID: root + "." + snmp.OID(platform), Value: octets("S1")},
	}, scopes, time.Unix(100, 0))
	if err != nil {
		t.Fatal(err)
	}
	c := openClient(t, replay)
	std := c.Device().Chassis()
	d, err := c.Discover(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if _, err = std.Components(t.Context()); !errors.Is(err, snmp.ErrUnsupported) {
		t.Fatal(err)
	}
	got, err := d.Chassis().Components(t.Context())
	if err != nil || got.Completion != snmp.Complete || len(got.Data) != 1 {
		t.Fatalf("%+v %v", got, err)
	}
	row := got.Data[0]
	if row.Kind != snmp.ComponentChassis || row.Source != serial || row.Index != platform ||
		row.Serial.Value != "S1" || row.Model.State != snmp.Absent {
		t.Fatalf("%+v", row)
	}
}
