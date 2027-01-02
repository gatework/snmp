package driver

import (
	"context"
	"maps"
	"net"
	"slices"
	"strconv"
	"strings"

	"github.com/gatework/snmp/internal/wireless"
)

// Meraki MR reports consecutive SSID slots in dot11 tables. Each aprN
// interface owns one full group of channel rows with a separate ifIndex.
const (
	merakiStart = 10
	merakiSlots = 15
)

func (c *Client) merakiRadios(ctx context.Context) (Sample[[]Radio], error) {
	t := project(ctx, c.reader, dot11CurrentChannel)
	return t.finish(t.merakiLayout(ctx))
}

func (t *projection) merakiInterfaces() []IfIndex {
	ports := make(map[uint64]IfIndex)
	for k := range t.columns[ifDescr].Data {
		name, ok := strings.CutPrefix(t.text(ifDescr, k).Value, "apr")
		if !ok {
			continue
		}
		number, err := strconv.ParseUint(name, 10, 32)
		if err != nil {
			continue
		}
		idx, err := ParseIfIndex(k)
		if err != nil || ports[number] != 0 {
			t.invalid(ifDescr, k)
			return nil
		}
		ports[number] = idx
	}
	ordered := make([]IfIndex, 0, len(ports))
	for _, n := range slices.Sorted(maps.Keys(ports)) {
		ordered = append(ordered, ports[n])
	}
	return ordered
}

func (t *projection) merakiLayout(ctx context.Context) []Radio {
	if len(t.columns[t.primary].Data) == 0 {
		return nil
	}
	t.load(ctx, dot11CurrentChannel, ifDescr)
	for _, sym := range []Symbol{dot11CurrentChannel, ifDescr} {
		if coverage := t.columns[sym].Completion; coverage != Complete {
			if coverage == Unsupported {
				t.issues = append(t.issues, ErrUnsupported)
			}
			return nil
		}
	}
	ports := t.merakiInterfaces()
	if len(ports) == 0 || len(t.columns[dot11CurrentChannel].Data) != len(ports)*merakiSlots {
		t.invalid(dot11CurrentChannel, numberKey(merakiStart))
		return nil
	}
	rows := make([]Radio, 0, len(ports))
	for i, idx := range ports {
		start := uint32(merakiStart + i*merakiSlots)
		channel := t.number(dot11CurrentChannel, numberKey(start))
		for slot := range uint32(merakiSlots) {
			k := numberKey(start + slot)
			if channel.State != Present || t.number(dot11CurrentChannel, k) != channel {
				t.invalid(dot11CurrentChannel, k)
				return nil
			}
		}
		row := Radio{Key: numberKey(start), Source: dot11CurrentChannel, Interface: Field[IfIndex]{State: Present, Value: idx}}
		if channel.Value != 0 {
			row.Channel = t.cell(dot11CurrentChannel, row.Key, radioChannel)
		}
		rows = append(rows, row)
	}
	return rows
}

func (t *projection) merakiSSIDs(ctx context.Context) []wireless.SSID {
	radios := t.merakiLayout(ctx)
	if len(radios) == 0 {
		return nil
	}
	t.load(ctx, dot11StationID)
	var rows []wireless.SSID
	for _, k := range t.keys() {
		n, err := strconv.ParseUint(string(k), 10, 32)
		if err != nil || n < merakiStart || n >= uint64(merakiStart+len(radios)*merakiSlots) {
			t.invalid(t.primary, k)
			continue
		}
		name := t.octets(t.primary, k)
		if name.State == Present && len(name.Value) == 0 {
			continue
		}
		offset := uint32(n) - merakiStart
		rows = append(rows, wireless.SSID{
			Source: t.primary, Key: k, Name: name, Interface: radios[offset/merakiSlots].Interface,
			Slot:  Field[uint32]{State: Present, Value: offset%merakiSlots + 1},
			BSSID: t.cell(dot11StationID, k, merakiBSSID),
		})
	}
	return rows
}

func merakiBSSID(v Value) (net.HardwareAddr, error) {
	if v.Kind == Octets && len(v.Bytes) == 17 && v.Bytes[2] == ':' {
		mac, err := net.ParseMAC(string(v.Bytes))
		if err == nil && len(mac) == 6 {
			return mac, nil
		}
	}
	return MAC(v)
}
