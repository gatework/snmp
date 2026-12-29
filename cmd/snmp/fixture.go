package main

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/gatework/snmp"
)

// demoReader describes an entirely synthetic device. All omitted tables
// on this device are empty. Recorded agents should use snmp.NewReplay.
type demoReader struct {
	device string
	cells  map[snmp.OID][]demoCell
}

func (demoReader) SnapshotTime() time.Time { return time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC) }

func (demoReader) Offline() bool { return true }

func (r demoReader) WalkNext(ctx context.Context, oid snmp.OID, yield func(snmp.Index, snmp.Value) error) (snmp.Observation, error) {
	return r.Walk(ctx, oid, yield)
}

func text(s string) snmp.Value  { return snmp.Value{Kind: snmp.Octets, Bytes: []byte(s)} }
func number(n int64) snmp.Value { return snmp.Value{Kind: snmp.Integer, Int: n} }

func (r demoReader) Read(ctx context.Context, oid snmp.OID) (snmp.Value, error) {
	if err := ctx.Err(); err != nil {
		return snmp.Value{}, err
	}
	if r.legacyDuplex(oid) {
		return snmp.Value{}, snmp.ErrUnsupported
	}
	switch oid {
	case "1.3.6.1.2.1.1.1.0":
		switch r.device {
		case "switch-01":
			return text("Cisco C3550"), nil
		case "switch-02":
			return text("Catalyst 1300 Series Managed Switch"), nil
		}
		return text("Offline switch"), nil
	case "1.3.6.1.2.1.1.2.0":
		switch r.device {
		case "switch-01":
			return snmp.Value{Kind: snmp.ObjectID, OID: "1.3.6.1.4.1.9.1.366"}, nil
		case "switch-02":
			return snmp.Value{Kind: snmp.ObjectID, OID: "1.3.6.1.4.1.9.1.3239"}, nil
		}
		return snmp.Value{Kind: snmp.ObjectID, OID: "1.3.6.1.4.1.32473.1"}, nil
	case "1.3.6.1.2.1.1.3.0":
		return snmp.Value{Kind: snmp.Unsigned, Uint: 1000}, nil
	case "1.3.6.1.2.1.1.5.0":
		if r.device != "" {
			return text(r.device), nil
		}
		return text(defaultDevice), nil
	case "1.3.6.1.2.1.1.7.0":
		return number(6), nil
	}
	for root, cells := range r.rows() {
		key, err := oid.IndexUnder(root)
		if err != nil {
			continue
		}
		for _, row := range cells {
			if row.key == key {
				return row.value, nil
			}
		}
	}
	return snmp.Value{}, snmp.ErrMissing
}

// Synthetic switches expose port 12 through different index spaces.
func batchClient(ctx context.Context, device string) (*snmp.Client, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	cells := demoRows()
	cells["1.3.6.1.2.1.2.2.1.14"] = []demoCell{{"1", snmp.Value{Kind: snmp.Unsigned, Uint: 0}}}
	extra := map[snmp.Symbol]demoCell{}
	switch device {
	case "switch-01":
		extra["CISCO-STACK-MIB::portIfIndex"] = demoCell{"2.7", number(12)}
		extra["CISCO-STACK-MIB::portDuplex"] = demoCell{"2.7", number(2)}
	case "switch-02":
		extra["MAU-MIB::ifMauStatus"] = demoCell{"12.3", number(3)}
		extra["MAU-MIB::ifMauType"] = demoCell{"12.3", snmp.Value{Kind: snmp.ObjectID, OID: "1.3.6.1.2.1.26.4.16"}}
	case defaultDevice:
	default:
		return nil, errors.New("unknown offline device")
	}
	if device != defaultDevice {
		extra["IF-MIB::ifIndex"] = demoCell{"12", number(12)}
		extra["IF-MIB::ifDescr"] = demoCell{"12", text("GigabitEthernet0/12")}
		extra["IF-MIB::ifName"] = demoCell{"12", text("Gi0/12")}
	}
	for symbol, cell := range extra {
		root, err := snmp.DefaultCatalog().Resolve(symbol)
		if err != nil {
			return nil, err
		}
		cells[root] = append(cells[root], cell)
	}
	return snmp.New(demoReader{device: device, cells: cells}, snmp.WithDeviceID(device))
}

type demoCell struct {
	key   snmp.Index
	value snmp.Value
}

// The same synthetic rows back full-column, prefix and exact-instance reads.
func demoRows() map[snmp.OID][]demoCell {
	const remote = "1.3.111.2.802.1.1.13.1.4.1.1."
	const mac = "\x00\x11\x22\x33\x44\x55"
	const fdb = "7.0.17.34.51.68.85"
	const peer = "0.1.1.1"
	return map[snmp.OID][]demoCell{
		"1.3.6.1.2.1.2.2.1.1":            {{"1", number(1)}, {"2", number(2)}},
		"1.3.6.1.2.1.2.2.1.2":            {{"1", text("eth1")}, {"2", text("eth2")}},
		"1.3.6.1.2.1.31.1.1.1.1":         {{"1", text("eth1")}, {"2", text("eth2")}},
		"1.3.6.1.2.1.31.1.1.1.18":        {{"1", text("desk-0")}},
		"1.3.6.1.2.1.2.2.1.8":            {{"1", number(1)}, {"2", number(2)}},
		"1.3.6.1.2.1.17.1.4.1.2":         {{"9", number(1)}},
		"1.3.6.1.2.1.17.7.1.2.2.1.2":     {{fdb, number(9)}},
		"1.3.6.1.2.1.17.7.1.2.2.1.3":     {{fdb, number(3)}},
		"1.3.6.1.2.1.17.7.1.4.2.1.3":     {{"0.100", number(7)}},
		"1.3.6.1.2.1.4.22.1.2":           {{"101.192.0.2.10", text(mac)}},
		"1.3.111.2.802.1.1.13.1.1.9.1.2": {{"1", text("\x01\x80\xc2\x00\x00\x0e")}},
		remote + "6":                     {{peer, text("station")}},
		remote + "7":                     {{peer, number(3)}},
		remote + "8":                     {{peer, text(mac)}},
		remote + "13":                    {{peer, text("\x01\x00")}},
	}
}

func (r demoReader) Walk(ctx context.Context, oid snmp.OID, yield func(snmp.Index, snmp.Value) error) (snmp.Observation, error) {
	obs := snmp.Observation{Completion: snmp.Complete, ObservedAt: r.SnapshotTime()}
	if r.legacyDuplex(oid) {
		obs.Completion = snmp.Unsupported
		return obs, snmp.ErrUnsupported
	}
	var rows []demoCell
	var prefix string
	for root, cells := range r.rows() {
		if root == oid {
			rows = cells
			break
		}
		if key, err := oid.IndexUnder(root); err == nil {
			rows, prefix = cells, string(key)+"."
			break
		}
	}
	for _, row := range rows {
		suffix, ok := strings.CutPrefix(string(row.key), prefix)
		if !ok {
			continue
		}
		if err := ctx.Err(); err != nil {
			return obs, err
		}
		if err := yield(snmp.Index(suffix), row.value); err != nil {
			return obs, err
		}
	}
	if r.device == defaultDevice && oid == "1.3.6.1.2.1.2.2.1.14" {
		obs.Completion = snmp.Partial
		return obs, snmp.ErrIncomplete
	}
	return obs, ctx.Err()
}

func (r demoReader) legacyDuplex(oid snmp.OID) bool {
	const ether = "1.3.6.1.2.1.10.7.2.1.19"
	return (r.device == "switch-01" || r.device == "switch-02") &&
		(oid == ether || strings.HasPrefix(string(oid), ether+"."))
}

func (r demoReader) rows() map[snmp.OID][]demoCell {
	if r.cells != nil {
		return r.cells
	}
	return demoRows()
}
