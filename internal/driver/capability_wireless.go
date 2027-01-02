package driver

import (
	"bytes"
	"context"
	"net"
	"net/netip"
	"strconv"
	"strings"

	"github.com/gatework/snmp/internal/capability"
	"github.com/gatework/snmp/internal/query"
	"github.com/gatework/snmp/internal/schema"
	"github.com/gatework/snmp/internal/wireless"
)

// Radio is an IEEE802dot11 interface or a controller-managed AP radio.
// Channel preserves vendor suffixes such as bandwidth and channel modifiers.
type Radio = wireless.Radio

type radioInventoryColumns struct {
	channel, name, model, serial, address Symbol
}

type wirelessDriver struct {
	ssid     Symbol
	radio    radioInventoryColumns
	radios   func(*Client, context.Context) (Sample[[]Radio], error)
	stations func(*Client, context.Context) (Sample[[]Association], error)
}

func wirelessFor(id string, dir schema.Catalog) wirelessDriver {
	d := wirelessDriver{radios: (*Client).standardRadios}
	switch id {
	case "layer3.aruba":
		d.radio = radioInventoryColumns{wlanAPRadioChannel, wlanAPName, wlanAPModelName, wlanAPSerialNumber, wlanAPIPAddress}
		d.stations = stationTable(nUserAPBSSID, (*projection).arubaAssociations)
	case "layer3.arubainstant":
		d.ssid = aiWlanESSID
		d.radio = radioInventoryColumns{aiRadioChannel, aiAPName, aiAPModelName, aiAPSerialNum, aiAPIPAddress}
		d.stations = stationTable(aiClientWlanMACAddress, (*projection).instantAssociations)
	case "layer2.airespace", "layer3.c9800", "layer2.n2270":
		d.radio = radioInventoryColumns{bsnAPIfPhyChannelNumber, bsnAPName, bsnAPModel, bsnAPSerialNumber, bsnAPIPAddress}
		d.stations = stationTable(bsnMobileStationAPMACAddr, (*projection).airespaceAssociations)
	case fortiAPClass:
		const key = "fap_radio_channel"
		if defs, ok := supplementBindings(id, []string{key}, dir); ok {
			d.radio.channel = Symbol(defs[key].Symbol)
		}
		d.radios, d.stations = (*Client).fortiRadios, (*Client).fortiStations
	case "layer3.meraki":
		d.ssid, d.radio.channel = dot11DesiredSSID, dot11CurrentChannel
		d.radios = (*Client).merakiRadios
	default:
		d.ssid = dot11DesiredSSID
		d.radio.channel = dot11CurrentChannel
	}
	return d
}

func stationTable(source Symbol, decode func(*projection, context.Context) (Sample[[]Association], error)) func(*Client, context.Context) (Sample[[]Association], error) {
	return func(c *Client, ctx context.Context) (Sample[[]Association], error) {
		return decode(project(ctx, c.reader, source), ctx)
	}
}

func radioChannel(v Value) (string, error) {
	if v.Kind == Octets {
		return Text(v)
	}
	n, err := unsigned32(v)
	if err != nil {
		return "", err
	}
	return strconv.FormatUint(uint64(n), 10), nil
}

func indexedMAC(k Index, tail int) (net.HardwareAddr, []uint32, bool) {
	p, err := indexParts(k, 6+tail)
	if err != nil {
		return nil, nil, false
	}
	mac, ok := capability.Bytes(p[:6])
	return net.HardwareAddr(mac), p[6:], ok
}

// RadioInventory uses a single, profile-specific AP index space per call.
func (c *Client) RadioInventory(ctx context.Context) (Sample[[]Radio], error) {
	ctx = c.operation(ctx)
	return c.strategy(ctx).wireless.radios(c, ctx)
}

func (c *Client) standardRadios(ctx context.Context) (Sample[[]Radio], error) {
	cols := c.strategy(ctx).wireless.radio
	t := project(ctx, c.reader, cols.channel)
	if cols.channel == dot11CurrentChannel {
		t.load(ctx, dot11StationID)
		if t.hasPrimaryRow() {
			t.loadSelection(ctx, dot11DesiredSSID, query.Selection{})
		}
	} else {
		t.load(ctx, cols.name, cols.model, cols.serial, cols.address)
	}
	var rows []Radio
	for _, k := range t.keys() {
		row := Radio{Key: k, Source: t.primary, Channel: t.cell(cols.channel, k, radioChannel)}
		if cols.channel == dot11CurrentChannel {
			idx, err := ParseIfIndex(k)
			if err != nil {
				t.invalid(t.primary, k)
				continue
			}
			row.Interface = Field[IfIndex]{State: Present, Value: idx}
			row.AP = t.cell(dot11StationID, k, MAC)
			row.DesiredSSID = t.octets(dot11DesiredSSID, k)
		} else {
			mac, tail, ok := indexedMAC(k, 1)
			if !ok {
				t.invalid(t.primary, k)
				continue
			}
			apKey, _, _ := strings.CutLast(string(k), ".")
			ap := Index(apKey)
			row.AP = Field[net.HardwareAddr]{State: Present, Value: mac}
			row.Slot = Field[uint32]{State: Present, Value: tail[0]}
			row.Name, row.Model, row.Serial = t.text(cols.name, ap), t.text(cols.model, ap), t.text(cols.serial, ap)
			row.Address = t.cell(cols.address, ap, IP)
		}
		rows = append(rows, row)
	}
	return t.finish(rows)
}

// Association retains the original station row. Aruba controller rows
// include IP in the key and a station may have several simultaneous rows.
type Association = wireless.Association

// Associations returns client attachments on supported controller profiles.
func (c *Client) Associations(ctx context.Context) (Sample[[]Association], error) {
	ctx = c.operation(ctx)
	read := c.strategy(ctx).wireless.stations
	if read == nil {
		return Sample[[]Association]{Completion: Unsupported}, ErrUnsupported
	}
	return read(c, ctx)
}

func (t *projection) arubaAssociations(ctx context.Context) (Sample[[]Association], error) {
	t.load(ctx, nUserCurrentVLAN, wlanStaAccessPointESSID)
	var rows []Association
	for _, k := range t.keys() {
		mac, tail, ok := indexedMAC(k, 4)
		ip, valid := capability.Bytes(tail)
		if !ok || !valid {
			t.invalid(t.primary, k)
			continue
		}
		suffix := strings.Split(string(k), ".")
		sta := Index(strings.Join(suffix[:6], "."))
		rows = append(rows, Association{Key: k, Source: t.primary, Station: mac,
			Address: Field[netip.Addr]{State: Present, Value: netip.AddrFrom4([4]byte(ip))},
			BSSID:   t.cell(nUserAPBSSID, k, MAC), VLAN: t.number(nUserCurrentVLAN, k), SSID: t.octets(wlanStaAccessPointESSID, sta),
		})
	}
	return t.finish(rows)
}

func (t *projection) airespaceAssociations(ctx context.Context) (Sample[[]Association], error) {
	t.load(ctx, bsnMobileStationAPIfSlotID, bsnMobileStationSSID, bsnMobileStationVLANID, bsnMobileStationIPAddress)
	var rows []Association
	for _, k := range t.keys() {
		mac, _, ok := indexedMAC(k, 0)
		if !ok {
			t.invalid(t.primary, k)
			continue
		}
		rows = append(rows, Association{Key: k, Source: t.primary, Station: mac,
			AP: t.cell(bsnMobileStationAPMACAddr, k, MAC), Slot: t.number(bsnMobileStationAPIfSlotID, k),
			SSID: t.octets(bsnMobileStationSSID, k), VLAN: t.number(bsnMobileStationVLANID, k),
			Address: t.cell(bsnMobileStationIPAddress, k, IP),
		})
	}
	return t.finish(rows)
}

func (t *projection) instantAssociations(ctx context.Context) (Sample[[]Association], error) {
	t.load(ctx, aiWlanMACAddress)
	if t.hasPrimaryRow() {
		t.loadSelection(ctx, aiWlanESSID, query.Selection{})
	}
	byBSSID := make(map[string]Index)
	for _, k := range SortedIndices(t.columns[aiWlanMACAddress].Data) {
		if _, _, ok := indexedMAC(k, 1); !ok {
			t.invalid(aiWlanMACAddress, k)
			continue
		}
		bssid := t.cell(aiWlanMACAddress, k, MAC)
		if bssid.State != Present {
			continue
		}
		id := bssid.Value.String()
		if _, exists := byBSSID[id]; exists {
			t.invalid(aiWlanMACAddress, k)
			byBSSID[id] = ""
			continue
		}
		byBSSID[id] = k
	}
	var rows []Association
	for _, k := range t.keys() {
		mac, _, ok := indexedMAC(k, 0)
		if !ok {
			t.invalid(t.primary, k)
			continue
		}
		row := Association{Key: k, Source: t.primary, Station: mac, BSSID: t.cell(t.primary, k, MAC)}
		wlan := byBSSID[row.BSSID.Value.String()]
		if wlan != "" && t.columns[aiWlanMACAddress].Completion == Complete {
			ap, _, _ := indexedMAC(wlan, 1)
			row.AP = Field[net.HardwareAddr]{State: Present, Value: bytes.Clone(ap)}
			row.SSID = t.octets(aiWlanESSID, wlan)
		}
		rows = append(rows, row)
	}
	return t.finish(rows)
}
