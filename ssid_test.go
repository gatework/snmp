package snmp_test

import (
	"bytes"
	"errors"
	"testing"
	"time"

	"github.com/gatework/snmp"
)

func TestStandardSSIDs(t *testing.T) {
	t.Parallel()
	const symbol = "IEEE802dot11-MIB::dot11DesiredSSID"
	root, err := snmp.DefaultCatalog().Resolve(symbol)
	if err != nil {
		t.Fatal(err)
	}
	r, err := snmp.NewReplay([]snmp.VarBind{{OID: root + ".9", Value: octets("\xff\x00*")}},
		map[snmp.OID]snmp.Completion{root: snmp.Complete}, time.Unix(7, 0))
	if err != nil {
		t.Fatal(err)
	}
	d := openClient(t, r).Device()
	rows, err := d.Wireless().SSIDs(t.Context())
	if err != nil || rows.Completion != snmp.Complete || len(rows.Data) != 1 || rows.ObservedAt.Unix() != 7 {
		t.Fatal(rows, err)
	}
	s := rows.Data[0]
	if s.Interface.Value != 9 || s.Key != "9" || s.Source != symbol || !bytes.Equal(s.Name.Value, []byte{255, 0, 42}) || s.BSSID.State != snmp.Unknown {
		t.Fatal(s)
	}
}

func TestDesiredSSIDOctetLimits(t *testing.T) {
	t.Parallel()
	const symbol = "IEEE802dot11-MIB::dot11DesiredSSID"
	limit := bytes.Repeat([]byte{0xff, 0}, 16)
	f := radioFixture{cells: map[snmp.Symbol]map[snmp.Index]snmp.Value{
		symbol: {
			"1":  octets(""),
			"2":  {Kind: snmp.Octets, BERType: 4, Bytes: make([]byte, 33)},
			"10": {Kind: snmp.Octets, BERType: 4, Bytes: limit},
		},
		"IEEE802dot11-MIB::dot11CurrentChannel": {"1": integer(1), "2": integer(6), "10": integer(11)},
		"IEEE802dot11-MIB::dot11StationID":      {},
	}}
	d := f.device(t, "synthetic radio", "layer3")
	method, err := d.Methods().Resolve(symbol)
	if err != nil {
		t.Fatal(err)
	}
	native, err := method.Read(t.Context())
	if !errors.Is(err, snmp.ErrMalformed) || native.Completion != snmp.Partial || len(native.Data) != 3 ||
		len(native.Data[1].Raw.Value.Bytes) != 33 || native.Data[1].Raw.Value.BERType != 4 {
		t.Fatal(native, err)
	}
	ssids, err := d.Wireless().SSIDs(t.Context())
	if !errors.Is(err, snmp.ErrMalformed) || ssids.Completion != snmp.Partial || len(ssids.Data) != 3 {
		t.Fatal(ssids, err)
	}
	radios, err := d.Wireless().Radios(t.Context())
	if !errors.Is(err, snmp.ErrMalformed) || radios.Completion != snmp.Partial || len(radios.Data) != 3 {
		t.Fatal(radios, err)
	}
	for i, want := range []snmp.State{snmp.Present, snmp.Invalid, snmp.Present} {
		name, radio, row := ssids.Data[i], radios.Data[i], native.Data[i]
		if name.Key != row.Index || radio.Key != row.Index || name.Name.State != want || row.Value.State != want ||
			radio.DesiredSSID.State != want || radio.Channel.State != snmp.Present ||
			!bytes.Equal(name.Name.Value, radio.DesiredSSID.Value) {
			t.Fatal(name, radio, row)
		}
	}
	if len(ssids.Data[0].Name.Value) != 0 || !bytes.Equal(ssids.Data[2].Name.Value, limit) {
		t.Fatal(ssids)
	}
}

func TestOptionalDesiredSSIDCoverage(t *testing.T) {
	t.Parallel()
	column := func(name snmp.Symbol) snmp.OID {
		t.Helper()
		oid, err := snmp.DefaultCatalog().Resolve(name)
		if err != nil {
			t.Fatal(err)
		}
		return oid
	}
	channel := column("IEEE802dot11-MIB::dot11CurrentChannel")
	station := column("IEEE802dot11-MIB::dot11StationID")
	ssid := column("IEEE802dot11-MIB::dot11DesiredSSID")
	for _, tc := range []struct {
		coverage, want snmp.Completion
		state          snmp.State
	}{
		{snmp.Unsupported, snmp.Complete, snmp.Unknown},
		{snmp.Complete, snmp.Complete, snmp.Absent},
		{snmp.Partial, snmp.Partial, snmp.Unknown},
	} {
		r, err := snmp.NewReplay([]snmp.VarBind{{OID: channel + ".9", Value: integer(6)}},
			map[snmp.OID]snmp.Completion{channel: snmp.Complete, station: snmp.Complete, ssid: tc.coverage}, time.Unix(7, 0))
		if err != nil {
			t.Fatal(err)
		}
		rows, err := openClient(t, r).Device().Wireless().Radios(t.Context())
		if tc.want == snmp.Complete && err != nil || tc.want == snmp.Partial && !errors.Is(err, snmp.ErrIncomplete) ||
			rows.Completion != tc.want || len(rows.Data) != 1 || rows.Data[0].DesiredSSID.State != tc.state || rows.Data[0].Channel.Value != "6" {
			t.Error(tc, rows, err)
		}
	}
}

func TestInstantESSIDColumnLimits(t *testing.T) {
	t.Parallel()
	const (
		first = "2.1.2.3.4.5.1"
		last  = "2.1.2.3.4.5.2"
	)
	a, b := octets("\x02\x01\x02\x03\x04\x06"), octets("\x02\x01\x02\x03\x04\x07")
	f := radioFixture{
		oid: "1.3.6.1.4.1.14823.1.2.42",
		cells: map[snmp.Symbol]map[snmp.Index]snmp.Value{
			"AI-AP-MIB::aiWlanESSID": {
				first: {Kind: snmp.Octets, Bytes: bytes.Repeat([]byte("x"), 256)},
				last:  {Kind: snmp.Octets, Bytes: bytes.Repeat([]byte("y"), 255)},
			},
			"AI-AP-MIB::aiWlanMACAddress":       {first: a, last: b},
			"AI-AP-MIB::aiClientWlanMACAddress": {"2.6.7.8.9.10": a, "2.6.7.8.9.11": b},
		},
	}
	w := f.device(t, "AOS-10 Version 10.6.0", "layer3.arubainstant").Wireless()
	names, err := w.SSIDs(t.Context())
	if !errors.Is(err, snmp.ErrMalformed) || names.Completion != snmp.Partial || len(names.Data) != 2 ||
		names.Data[0].Name.State != snmp.Invalid || names.Data[1].Name.State != snmp.Present || len(names.Data[1].Name.Value) != 255 {
		t.Fatal(names, err)
	}
	clients, err := w.Associations(t.Context())
	if !errors.Is(err, snmp.ErrMalformed) || clients.Completion != snmp.Partial || len(clients.Data) != 2 ||
		clients.Data[0].SSID.State != snmp.Invalid || clients.Data[0].AP.State != snmp.Present ||
		clients.Data[1].SSID.State != snmp.Present || !bytes.Equal(clients.Data[1].SSID.Value, names.Data[1].Name.Value) {
		t.Fatal(clients, err)
	}
}

func TestAOS10SSIDs(t *testing.T) {
	t.Parallel()
	const key = "2.1.2.3.4.5.7"
	const bssid = "AI-AP-MIB::aiWlanMACAddress"
	f := radioFixture{
		oid: "1.3.6.1.4.1.14823.1.2.42",
		cells: map[snmp.Symbol]map[snmp.Index]snmp.Value{
			"AI-AP-MIB::aiWlanESSID": {key: octets("office")},
			bssid:                    {key: octets("\x02\x01\x02\x03\x04\x06")},
		},
	}
	d := f.device(t, "AOS-10 Version 10.6.0", "layer3.arubainstant")
	rows, err := d.Wireless().SSIDs(t.Context())
	if err != nil || len(rows.Data) != 1 || rows.Completion != snmp.Complete {
		t.Fatal(rows, err)
	}
	s := rows.Data[0]
	if s.Key != key || s.Slot.Value != 7 || s.AP.Value.String() != "02:01:02:03:04:05" ||
		s.BSSID.Value.String() != "02:01:02:03:04:06" || string(s.Name.Value) != "office" || s.Interface.State != snmp.Unknown {
		t.Fatal(s)
	}
}

func TestN2270RadioAssociation(t *testing.T) {
	t.Parallel()
	const (
		ap  = "2.1.2.3.4.5"
		sta = "2.6.7.8.9.10"
		src = "AIRESPACE-WIRELESS-MIB::"
	)
	f := radioFixture{cells: map[snmp.Symbol]map[snmp.Index]snmp.Value{
		src + "bsnAPIfPhyChannelNumber": {ap + ".1": integer(36)},
		src + "bsnAPName":               {ap: octets("ap-1")},
		src + "bsnAPModel":              {}, src + "bsnAPSerialNumber": {}, src + "bsnApIpAddress": {},
		src + "bsnMobileStationAPMacAddr":  {sta: octets("\x02\x01\x02\x03\x04\x05")},
		src + "bsnMobileStationAPIfSlotId": {sta: integer(1)},
		src + "bsnMobileStationSsid":       {sta: octets("net")},
		src + "bsnMobileStationVlanId":     {sta: integer(25)},
		src + "bsnMobileStationIpAddress":  {},
	}}
	d := f.device(t, "Nortel Networks WLAN - Security Switch", "layer2.n2270")
	radios, err := d.Wireless().Radios(t.Context())
	if err != nil || len(radios.Data) != 1 || radios.Data[0].Channel.Value != "36" {
		t.Fatal(radios, err)
	}
	rows, err := d.Wireless().Associations(t.Context())
	if err != nil || len(rows.Data) != 1 {
		t.Fatal(rows, err)
	}
	station, radio := rows.Data[0], radios.Data[0]
	if station.AP.Value.String() != radio.AP.Value.String() || station.Slot != radio.Slot ||
		station.Slot.Value != 1 || station.VLAN.Value != 25 || station.Key != sta || string(station.SSID.Value) != "net" {
		t.Fatal(station)
	}
	if _, err := d.Wireless().SSIDs(t.Context()); !errors.Is(err, snmp.ErrUnsupported) {
		t.Fatal(err)
	}
}
