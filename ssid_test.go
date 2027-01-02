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
