package driver

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"testing"
)

func TestFortiAPMissingCatalog(t *testing.T) {
	c := componentClient(t, componentFixture{Class: "layer2.fortiap"})
	radios, err := c.RadioInventory(t.Context())
	if !errors.Is(err, ErrUnsupported) || radios.Completion != Unsupported || len(radios.Data) != 0 {
		t.Fatal(radios, err)
	}
	states, err := c.Associations(t.Context())
	if !errors.Is(err, ErrUnsupported) || states.Completion != Unsupported || len(states.Data) != 0 {
		t.Fatal(states, err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err = c.Associations(ctx); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if err = c.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err = c.RadioInventory(t.Context()); !errors.Is(err, ErrClosed) {
		t.Fatal(err)
	}
}

// The fixture contains already decoded values. It does not declare a private
// MIB, nor does it grant a client the ability to read private columns.
func TestFortiAPTyped(t *testing.T) {
	var fixture map[string]any
	data, err := os.ReadFile("../../testdata/optional_fortiap.json")
	if err != nil {
		t.Fatal(err)
	}
	if e := json.Unmarshal(data, &fixture); e != nil || len(fixture) == 0 {
		t.Fatal(e)
	}
	var f fortiSnapshot
	f.status = Complete
	f.inputs = fortiAPFixture(fixture)
	f.mapRadios()
	radios := f.radioInventory()
	if len(radios) != 3 || radios[2].Interface.State != Absent || radios[0].Key != "0" || radios[0].Slot.State != Present || radios[0].Slot.Value != 0 || radios[0].Interface.Value != 2 || radios[0].Channel.Value != "11" || radios[0].Name.Value != "wifi0" || radios[0].Serial.Value != "FAP12345" || radios[1].Model.Value != "FP221E" {
		t.Fatalf("radios %+v", radios)
	}
	// A malformed station must not hide valid peers.
	rows := f.associations()
	if !errors.Is(f.issue, ErrMalformed) || f.status != Partial || len(rows) != 3 || rows[2].Slot.Value != 3 || string(rows[2].SSID.Value) != "Unmapped" {
		t.Fatal(rows, f.issue)
	}
	if rows[0].Station.String() != "00:11:22:33:44:55" || rows[0].BSSID.Value.String() != "02:11:22:33:44:55" || rows[0].VLAN.Value != 18 || string(rows[0].SSID.Value) != "Guest" || rows[1].VLAN.State != Absent || rows[1].Station.String() != "10:20:30:40:50:60" || rows[1].Slot.Value != 1 {
		t.Fatalf("associations %+v", rows)
	}
	delete(f.inputs["fap_sta_ssid"].Rows, "1.12.1.2.3")
	f.issue, f.status = nil, Complete
	f.observe("fap_sta_vlan", Sample[sourceData]{Data: f.inputs["fap_sta_vlan"], Completion: Partial}, ErrIncomplete)
	delete(f.inputs, "i_mac")
	raw := []byte{0, 255, 42}
	decoded, err := decodeSource(Binding{Key: "fap_sta_ssid"}, capBytes(raw...))
	if err != nil {
		t.Fatal(err)
	}
	f.inputs["fap_sta_ssid"].Rows[rows[0].Key] = Field[sourceValue]{State: Present, Value: decoded}
	raw[0] = 42
	rows = f.associations()
	if len(rows) != 3 || rows[2].Slot.Value != 3 || string(rows[2].SSID.Value) != "Unmapped" || rows[1].VLAN.State != Unknown || rows[0].VLAN.Value != 18 || rows[0].BSSID.State != Unknown || !bytes.Equal(rows[0].SSID.Value, []byte{0, 255, 42}) || !errors.Is(f.issue, ErrIncomplete) {
		t.Fatal(rows, f.issue)
	}
}

func TestFortiAPAmbiguousMapping(t *testing.T) {
	inputs := fortiAPFixture(map[string]any{
		"fap_radio_channel": map[string]any{"0": float64(11)},
		"i_description":     map[string]any{"1": "wifi0", "2": "wifi0"},
		"fap_sta_ssid":      map[string]any{"0.1.6.0.17.34.51.68.85": "Guest"},
	})
	f := fortiSnapshot{inputs: inputs, status: Complete}
	f.mapRadios()
	radios, stations := f.radioInventory(), f.associations()
	if len(radios) != 1 || radios[0].Interface.State != Invalid || len(stations) != 1 || stations[0].BSSID.State != Unknown || string(stations[0].SSID.Value) != "Guest" {
		t.Fatal(radios, stations)
	}
}
