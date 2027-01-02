package snmp_test

import (
	"cmp"
	"context"
	"errors"
	"math"
	"testing"
	"time"

	"github.com/gatework/snmp"
)

type radioFixture struct {
	oid     snmp.OID
	cells   map[snmp.Symbol]map[snmp.Index]snmp.Value
	partial snmp.Symbol
}

func (f radioFixture) device(t *testing.T, description, driver string) *snmp.Device {
	t.Helper()
	c := snmp.DefaultCatalog()
	var rows []snmp.VarBind
	coverage := make(map[snmp.OID]snmp.Completion)
	for name, value := range map[snmp.Symbol]snmp.Value{
		"SNMPv2-MIB::sysDescr":    octets(description),
		"SNMPv2-MIB::sysObjectID": {Kind: snmp.ObjectID, OID: cmp.Or(f.oid, "1.3.6.1.4.1.999999.1")},
		"SNMPv2-MIB::sysUpTime":   {Kind: snmp.Unsigned, Uint: 5},
		"SNMPv2-MIB::sysName":     octets("test"),
		"SNMPv2-MIB::sysServices": integer(6),
	} {
		oid, err := c.Resolve(name)
		if err != nil {
			t.Fatal(err)
		}
		rows = append(rows, snmp.VarBind{OID: oid, Value: value})
	}
	for sym, col := range f.cells {
		root, err := c.Resolve(sym)
		if err != nil {
			t.Fatal(err)
		}
		coverage[root] = snmp.Complete
		if f.partial == sym {
			coverage[root] = snmp.Partial
		}
		for idx, v := range col {
			rows = append(rows, snmp.VarBind{OID: root + "." + snmp.OID(idx), Value: v})
		}
	}
	r, err := snmp.NewReplay(rows, coverage, time.Unix(42, 0))
	if err != nil {
		t.Fatal(err)
	}
	client := openClient(t, r)
	standard := client.Device().Wireless()
	if _, err := standard.AccessPoints(t.Context()); !errors.Is(err, snmp.ErrUnsupported) {
		t.Fatal(err)
	}
	if _, err := standard.ClientStatistics(t.Context()); !errors.Is(err, snmp.ErrUnsupported) {
		t.Fatal(err)
	}
	d, err := client.Discover(t.Context())
	if err != nil || d.Profile().Driver != driver {
		t.Fatal(d.Profile(), err)
	}
	return d
}

const controllerDescription = "Cisco IOS Software C9800-L Software"

func TestAPTagsAndUplinks(t *testing.T) {
	t.Parallel()
	const ap = "0.1.2.3.4.5"
	const second = "0.1.2.3.4.6"
	const ports = "CISCO-LWAPP-CDP-MIB::clcCdpApCacheNeighInterface"
	fixture := radioFixture{cells: map[snmp.Symbol]map[snmp.Index]snmp.Value{
		"CISCO-LWAPP-AP-MIB::cLApName":                {ap: octets("first"), second: octets("second")},
		"CISCO-LWAPP-AP-MIB::cLApIfMacAddress":        {ap: {Kind: snmp.Octets, Bytes: []byte{10, 11, 12, 13, 14, 15}}},
		"CISCO-LWAPP-AP-MIB::cLApSiteTagName":         {ap: octets("west")},
		"CISCO-LWAPP-AP-MIB::cLApPolicyTagName":       {ap: octets("policy")},
		"CISCO-LWAPP-AP-MIB::cLApRfTagName":           {ap: octets("rf")},
		"CISCO-LWAPP-AP-MIB::cLApTagSource":           {ap: integer(2)},
		"CISCO-LWAPP-CDP-MIB::clcCdpApCacheNeighName": {ap + ".2": octets("edge"), ap + ".10": octets("edge")},
		ports: {ap + ".2": octets("g2"), ap + ".10": octets("g10")},
		"CISCO-LWAPP-CDP-MIB::clcCdpApCacheNeighAddress": {ap + ".2": {Kind: snmp.Octets, Bytes: []byte{192, 0, 2, 10}}},
	}}
	for _, partial := range []snmp.Symbol{"", ports} {
		fixture.partial = partial
		d := fixture.device(t, controllerDescription, "layer3.c9800")
		result, err := d.Wireless().AccessPoints(t.Context())
		status := snmp.Complete
		if partial != "" {
			status = snmp.Partial
		}
		if result.Completion != status || len(result.Data) != 2 || result.ObservedAt.Unix() != 42 || errors.Is(err, snmp.ErrIncomplete) != (partial != "") {
			t.Fatal(result, err)
		}
		first, other := result.Data[0], result.Data[1]
		if first.Name.Value != "first" || first.MAC.String() != "00:01:02:03:04:05" || first.EthernetMAC.Value.String() != "0a:0b:0c:0d:0e:0f" ||
			first.SiteTag.Value != "west" || first.PolicyTag.Value != "policy" || first.RFTag.Value != "rf" || first.TagSource.Value != "static" {
			t.Fatal(first)
		}
		links := first.Uplinks.Data
		if first.Uplinks.Completion != status || len(links) != 2 || links[0].DeviceIndex != 2 || links[0].Address.Value.String() != "192.0.2.10" ||
			links[1].Port.Value != "g10" || links[1].Address.State != snmp.Absent || other.SiteTag.State != snmp.Absent || len(other.Uplinks.Data) != 0 {
			t.Fatal(result)
		}
	}
}

func TestClientSignalAndCounters(t *testing.T) {
	t.Parallel()
	const key = "0.1.2.3.4.5"
	fixture := radioFixture{cells: map[snmp.Symbol]map[snmp.Index]snmp.Value{
		"AIRESPACE-WIRELESS-MIB::bsnMobileStationBytesReceived":    {key: {Kind: snmp.Unsigned, Uint: math.MaxUint64}},
		"AIRESPACE-WIRELESS-MIB::bsnMobileStationBytesSent":        {key: integer(0)},
		"AIRESPACE-WIRELESS-MIB::bsnMobileStationPacketsReceived":  {},
		"AIRESPACE-WIRELESS-MIB::bsnMobileStationPacketsSent":      {},
		"AIRESPACE-WIRELESS-MIB::bsnMobileStationSnr":              {key: integer(31)},
		"AIRESPACE-WIRELESS-MIB::bsnMobileStationRSSI":             {key: integer(-53), "0.1.2.3.4.6": integer(-44)},
		"CISCO-LWAPP-DOT11-CLIENT-MIB::cldcClientCurrentTxRateSet": {key: octets("\x01\x2c")},
	}}
	d := fixture.device(t, controllerDescription, "layer3.c9800")
	rows, err := d.Wireless().ClientStatistics(t.Context())
	if err != nil || rows.Completion != snmp.Complete || len(rows.Data) != 2 {
		t.Fatal(rows, err)
	}
	first := rows.Data[0]
	if first.TXBytes.State != snmp.Present || first.TXBytes.Value != 0 || first.RXBytes.Value != math.MaxUint64 ||
		first.RSSI.Value != -53 || first.SNR.Value != 31 || first.RatesBPS.Value[0] != 300_000_000 || rows.Data[1].RXBytes.State != snmp.Absent {
		t.Fatal(rows)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := d.Wireless().ClientStatistics(ctx); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

func TestDistinctClientAssociations(t *testing.T) {
	t.Parallel()
	const one = "0.1.2.3.4.5.6.7.8.9.10.11"
	const two = "0.1.2.3.4.5.6.7.8.9.10.12"
	f := radioFixture{cells: map[snmp.Symbol]map[snmp.Index]snmp.Value{
		"WLSX-SWITCH-MIB::staRxBytes": {one: integer(30), two: integer(40)},
		"WLSX-SWITCH-MIB::staTxBytes": {}, "WLSX-SWITCH-MIB::staRxPackets": {}, "WLSX-SWITCH-MIB::staTxPackets": {},
		"WLSX-SWITCH-MIB::staSignalToNoiseRatio": {}, "WLSX-SWITCH-MIB::staTransmitRate": {one: integer(3), two: integer(99)},
	}}
	d := f.device(t, "ArubaOS", "layer3.aruba")
	rows, err := d.Wireless().ClientStatistics(t.Context())
	if !errors.Is(err, snmp.ErrMalformed) || rows.Completion != snmp.Partial || len(rows.Data) != 2 {
		t.Fatal(rows, err)
	}
	a, b := rows.Data[0], rows.Data[1]
	if a.Station.String() != b.Station.String() || a.BSSID.Value.String() == b.BSSID.Value.String() || a.RatesBPS.Value[0] != 5_500_000 || b.RatesBPS.State != snmp.Invalid {
		t.Fatal(rows)
	}
}
