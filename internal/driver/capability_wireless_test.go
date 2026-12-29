package driver

import (
	"bytes"
	"errors"
	"testing"
)

func TestCapabilityRadio(t *testing.T) {
	c := capClient(t, "", nil,
		capRecord{dot11CurrentChannel, "9", capUint(6)},
		capRecord{dot11DesiredSSID, "9", capBytes(0xff, 0, 42)},
		capRecord{dot11StationID, "9", capBytes(0, 1, 2, 3, 4, 5)})
	s, err := c.RadioInventory(t.Context())
	if err != nil || len(s.Data) != 1 || s.Data[0].Interface.Value != 9 || s.Data[0].Channel.Value != "6" || !bytes.Equal(s.Data[0].DesiredSSID.Value, []byte{0xff, 0, 42}) {
		t.Fatal(s, err)
	}
	if _, err := c.Associations(t.Context()); !errors.Is(err, ErrUnsupported) {
		t.Fatal(err)
	}
}

func TestCapabilityWirelessProfiles(t *testing.T) {
	const ap = "0.1.2.3.4.5"
	const station = "6.7.8.9.10.11"
	records := []capRecord{
		{aiRadioChannel, ap + ".0", capText("36+")}, {aiAPName, ap, capText("instant")},
		{aiAPIPAddress, ap, capBytes(192, 0, 2, 1)},
		{aiClientWlanMACAddress, station, capBytes(11, 10, 9, 8, 7, 6)},
		{aiWlanMACAddress, ap + ".3", capBytes(11, 10, 9, 8, 7, 6)}, {aiWlanESSID, ap + ".3", capText("instant-ssid")},
		{wlanAPRadioChannel, ap + ".2", capUint(36)}, {wlanAPName, ap, capText("aruba")},
		{nUserAPBSSID, station + ".192.0.2.11", capBytes(11, 10, 9, 8, 7, 6)},
		{nUserAPBSSID, station + ".192.0.2.12", capBytes(11, 10, 9, 8, 7, 6)},
		{nUserCurrentVLAN, station + ".192.0.2.11", capUint(32)}, {wlanStaAccessPointESSID, station, capText("aruba-ssid")},
		{bsnAPIfPhyChannelNumber, ap + ".1", capUint(44)}, {bsnAPName, ap, capText("cisco")},
		{bsnMobileStationAPMACAddr, station, capBytes(0, 1, 2, 3, 4, 5)},
		{bsnMobileStationAPIfSlotID, station, capUint(1)}, {bsnMobileStationSSID, station, capText("cisco-ssid")},
		{bsnMobileStationIPAddress, station, capBytes(192, 0, 2, 22)},
	}
	for _, tc := range []struct {
		class, name, channel string
		count                int
	}{
		{"layer3.arubainstant", "instant", "36+", 1}, {"layer3.aruba", "aruba", "36", 2},
		{"layer2.airespace", "cisco", "44", 1}, {"layer3.c9800", "cisco", "44", 1},
	} {
		t.Run(tc.class, func(t *testing.T) {
			c := capClient(t, tc.class, nil, records...)
			radios, err := c.RadioInventory(t.Context())
			if err != nil || len(radios.Data) != 1 || radios.Data[0].Name.Value != tc.name || radios.Data[0].Channel.Value != tc.channel {
				t.Fatal(radios, err)
			}
			s, err := c.Associations(t.Context())
			if err != nil || len(s.Data) != tc.count || string(s.Data[0].SSID.Value) != tc.name+"-ssid" || s.Data[0].Station.String() != "06:07:08:09:0a:0b" {
				t.Fatal(s, err)
			}
			if tc.name == "aruba" {
				if s.Data[0].Address.Value == s.Data[1].Address.Value || s.Data[0].VLAN.Value != 32 || s.Data[1].VLAN.State != Absent {
					t.Fatal(s)
				}
			} else if !bytes.Equal(s.Data[0].AP.Value, radios.Data[0].AP.Value) {
				t.Fatal(s)
			}
		})
	}
}

func TestCapabilityWirelessPartial(t *testing.T) {
	c := capClient(t, "layer3.arubainstant", nil,
		capRecord{aiClientWlanMACAddress, "1.2.3.4.5.6", capBytes(1, 2, 3, 4, 5, 6)},
		capRecord{aiWlanMACAddress, "1.2.3.4.5.6.2", capBytes(1, 2, 3, 4, 5, 6)},
		capRecord{aiWlanMACAddress, "1.2.3.4.5.7.2", capBytes(1, 2, 3, 4, 5, 6)},
		capRecord{aiWlanESSID, "1.2.3.4.5.6.2", capText("one")})
	s, err := c.Associations(t.Context())
	if !errors.Is(err, ErrMalformed) || len(s.Data) != 1 || s.Data[0].SSID.State != Unknown {
		t.Fatal(s, err)
	}
}
