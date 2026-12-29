package snmp_test

import (
	"testing"

	"github.com/gatework/snmp"
)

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
