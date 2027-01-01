package snmp_test

import (
	"errors"
	"net/netip"
	"testing"

	"github.com/gatework/snmp"
)

func TestVRFConflictBlocksIPLocation(t *testing.T) {
	r := fixtureMethods("Cisco C3550")
	r.values["1.3.6.1.2.1.1.2.0"] = snmp.Value{Kind: snmp.ObjectID, OID: "1.3.6.1.4.1.9.1.366"}
	r.snapshotReader = endpointReader()
	c := openClient(t, r)
	ctx := t.Context()
	d, err := c.Discover(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for sym, cells := range map[snmp.Symbol][]snapshotCell{
		"CISCO-VRF-MIB::cvVrfName":               {{"1", octets("red")}, {"2", octets("blue")}},
		"CISCO-VRF-MIB::cvVrfInterfaceRowStatus": {{"1.101", integer(1)}, {"2.101", integer(1)}},
	} {
		oid, err := d.Catalog().Resolve(sym)
		if err != nil {
			t.Fatal(err)
		}
		r.tables[oid] = cells
	}
	s, err := d.Collect(ctx, snmp.CollectionQuery{Bindings: &snmp.BindingQuery{VRF: "blue"}, Endpoints: &snmp.EndpointQuery{}})
	if !errors.Is(err, snmp.ErrIncomplete) || !errors.Is(err, snmp.ErrMalformed) {
		t.Fatal(err)
	}
	loc := s.Endpoints().LookupIP(netip.MustParseAddr("192.0.2.1"))
	if loc.Bindings.Completion != snmp.Partial || len(loc.Bindings.Data) != 0 || loc.Confirmed.State == snmp.Present {
		t.Fatal(loc)
	}
}

func TestVRFKeyProtocolContext(t *testing.T) {
	keys := make(map[snmp.VRFKey]bool)
	for _, cfg := range []snmp.Config{
		{Version: snmp.Version2c, Community: "fixture", ContextID: "east"},
		{Version: snmp.Version2c, Community: "fixture", ContextID: "west"},
		{Version: snmp.Version3, V3: snmp.V3Config{Username: "fixture", ContextName: "north"}},
		{Version: snmp.Version3, V3: snmp.V3Config{Username: "fixture", ContextName: "south"}},
	} {
		// Dial creates a local UDP socket. Selecting a VRF performs no I/O.
		cfg.Target = "127.0.0.1"
		client, err := snmp.Dial(t.Context(), cfg)
		if err != nil {
			t.Fatal(err)
		}
		r := client.Device().Routing()
		key := r.VRF("").Key()
		if err := client.Close(); err != nil {
			t.Fatal(err)
		}
		expected := cfg.ContextID
		if cfg.Version == snmp.Version3 {
			expected = cfg.V3.ContextName
		}
		if key != (snmp.VRFKey{Name: "default", ProtocolContext: expected}) || keys[key] {
			t.Fatalf("unexpected or repeated key %+v for context %q", key, expected)
		}
		keys[key] = true
	}
}
