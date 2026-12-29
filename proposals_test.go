package snmp_test

import (
	"encoding/json"
	"testing"

	"github.com/gatework/snmp"
)

func TestChangeIntentPreservesZeroValues(t *testing.T) {
	key := snmp.MediaKey{Interface: 42, Index: 2}
	for _, tc := range []struct {
		proposal     snmp.Change
		action       snmp.ChangeAction
		field, value string
	}{
		{snmp.SetName(""), snmp.ActionSetName, "text", "\"\""},
		{snmp.SetPortAdmin(42, false), snmp.ActionSetPortAdmin, "enabled", "false"},
		{snmp.SetMediaSpeed(key, 0), snmp.ActionSetPortSpeed, "mbps", "0"},
		{snmp.SetMediaDuplex(key, snmp.FullDuplex), snmp.ActionSetPortDuplex, "mau_index", "2"},
		{snmp.SetTaggedVLAN(42, 7, true), snmp.ActionAddTaggedVLAN, "vlan", "7"},
		{snmp.SetTaggedVLAN(42, 7, false), snmp.ActionRemoveTaggedVLAN, "vlan", "7"},
		{snmp.SetPortPower(42, false), snmp.ActionSetPortPower, "enabled", "false"},
		{snmp.SetPower(1, 3, false), snmp.ActionSetPower, "enabled", "false"},
		{snmp.SetCDP(false), snmp.ActionSetCDP, "enabled", "false"},
	} {
		intent := tc.proposal.Intent()
		encoded, err := json.Marshal(intent)
		if err != nil {
			t.Fatal(err)
		}
		var fields map[string]json.RawMessage
		if err = json.Unmarshal(encoded, &fields); err != nil || intent.Action != tc.action || string(fields[tc.field]) != tc.value {
			t.Fatalf("%s field %s in %s: %v", tc.action, tc.field, encoded, err)
		}
		var roundTrip snmp.Intent
		if err = json.Unmarshal(encoded, &roundTrip); err != nil || roundTrip != intent {
			t.Fatalf("%s: %v", encoded, err)
		}
	}
}

func TestChangeMediaDoesNotDiscardEmptySelection(t *testing.T) {
	key := snmp.MediaKey{Interface: 42}
	if snmp.SetMediaSpeed(key, 100) != (snmp.Change{}) || snmp.SetMediaDuplex(key, snmp.FullDuplex) != (snmp.Change{}) {
		t.Fatal("missing explicit MAU selection was silently converted to automatic resolution")
	}
}
