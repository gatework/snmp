package driver

import (
	"bytes"
	"errors"
	"testing"
)

func merakiFixture() []capRecord {
	rows := []capRecord{
		{ifDescr, "1", capText("eth0")}, {ifDescr, "5", capText("apr10")}, {ifDescr, "42", capText("apr2")},
		{dot11DesiredSSID, "10", capBytes(255, 0, 42)}, {dot11DesiredSSID, "11", capText("")},
		{dot11DesiredSSID, "24", capText("same")}, {dot11DesiredSSID, "25", capText("same")},
		{dot11StationID, "10", capText("02:00:AA:00:00:01")}, {dot11StationID, "24", capBytes(2, 0, 0, 0, 0, 2)},
	}
	for n := uint32(10); n < 40; n++ {
		channel := uint64(6)
		if n >= 25 {
			channel = 36
		}
		rows = append(rows, capRecord{dot11CurrentChannel, numberKey(n), capUint(channel)})
	}
	return rows
}

func TestMerakiInventory(t *testing.T) {
	t.Parallel()
	c := capClient(t, "layer3.meraki", nil, merakiFixture()...)
	radios, err := c.RadioInventory(t.Context())
	if err != nil || len(radios.Data) != 2 || radios.Data[0].Interface.Value != 42 || radios.Data[0].Key != "10" ||
		radios.Data[1].Interface.Value != 5 || radios.Data[1].Key != "25" || radios.Data[1].Channel.Value != "36" {
		t.Fatal(radios, err)
	}
	got, err := c.SSIDs(t.Context())
	if err != nil || len(got.Data) != 3 || got.Completion != Complete {
		t.Fatal(got, err)
	}
	first, last, next := got.Data[0], got.Data[1], got.Data[2]
	if !bytes.Equal(first.Name.Value, []byte{255, 0, 42}) || first.BSSID.Value.String() != "02:00:aa:00:00:01" ||
		first.Key != "10" || first.Slot.Value != 1 || first.Interface.Value != 42 || last.BSSID.Value.String() != "02:00:00:00:00:02" ||
		last.Slot.Value != 15 || last.Interface.Value != 42 || next.Key != "25" || next.Interface.Value != 5 ||
		next.Slot.Value != 1 || next.BSSID.State != Absent || !bytes.Equal(last.Name.Value, next.Name.Value) {
		t.Fatal(got)
	}
}

func TestMerakiUncertainRadio(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		status map[Symbol]Completion
		change func([]capRecord) []capRecord
	}{
		{"partial names", map[Symbol]Completion{ifDescr: Partial}, nil},
		{"partial channels", map[Symbol]Completion{dot11CurrentChannel: Partial}, nil},
		{"missing slot", nil, func(rows []capRecord) []capRecord { return rows[:len(rows)-1] }},
		{"shifted slot", nil, func(rows []capRecord) []capRecord { rows[len(rows)-1].index = "40"; return rows }},
		{"mixed channels", nil, func(rows []capRecord) []capRecord { rows[len(rows)-1].value = capUint(11); return rows }},
		{"duplicate radio", nil, func(rows []capRecord) []capRecord { rows[1].value = capText("apr2"); return rows }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			rows := merakiFixture()
			if tc.change != nil {
				rows = tc.change(rows)
			}
			c := capClient(t, "layer3.meraki", tc.status, rows...)
			radios, err := c.RadioInventory(t.Context())
			if !errors.Is(err, ErrIncomplete) || radios.Completion != Partial || len(radios.Data) != 0 {
				t.Fatal(radios, err)
			}
			ssids, err := c.SSIDs(t.Context())
			if !errors.Is(err, ErrIncomplete) || ssids.Completion != Partial || len(ssids.Data) != 0 {
				t.Fatal(ssids, err)
			}
		})
	}
}

func TestMerakiBSSIDFailures(t *testing.T) {
	t.Parallel()
	rows := merakiFixture()
	rows = append(rows, capRecord{dot11StationID, "25", capText("broken address")})
	c := capClient(t, "layer3.meraki", nil, rows...)
	got, err := c.SSIDs(t.Context())
	if !errors.Is(err, ErrMalformed) || got.Completion != Partial || len(got.Data) != 3 || got.Data[2].BSSID.State != Invalid {
		t.Fatal(got, err)
	}
	c = capClient(t, "layer3.meraki", map[Symbol]Completion{dot11StationID: Partial}, merakiFixture()...)
	got, err = c.SSIDs(t.Context())
	if !errors.Is(err, ErrIncomplete) || got.Completion != Partial || len(got.Data) != 3 || got.Data[2].BSSID.State != Unknown {
		t.Fatal(got, err)
	}
}
