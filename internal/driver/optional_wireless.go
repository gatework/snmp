package driver

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"

	"github.com/gatework/snmp/internal/model"
)

// Supplemental wireless rows keep the original radio and station suffixes.
// Secondary columns are only read when their own MIB leaves are available.
type fortiSnapshot struct {
	fortiAP
	source     Symbol
	status     Completion
	incomplete map[string]bool
	issue      error
}

func (c *Client) fortiRead(ctx context.Context, primary string, extras ...[]string) *fortiSnapshot {
	snap := &fortiSnapshot{status: Unsupported}
	snap.inputs = make(map[string]sourceData)

	if err := c.CheckOpen(ctx); err != nil {
		snap.issue = err
		return snap
	}
	bindings, ok := supplementBindings(fortiAPClass, []string{primary}, c.Directory)
	if !ok {
		snap.issue = ErrUnsupported
		return snap
	}
	snap.source = Symbol(bindings[primary].Symbol)
	sample, err := c.input(ctx, bindings[primary])
	if sample.Completion == Unsupported && len(sample.Data.Rows) == 0 && (err == nil || model.Only(err, ErrUnsupported)) {
		snap.issue = ErrUnsupported
		return snap
	}
	snap.status = Complete
	snap.observe(primary, sample, err)
	if len(sample.Data.Rows) == 0 {
		return snap
	}
	// Station observations have their own identity even without a radio or
	// interface table. Mapping columns only enrich an existing observation.
	for _, name := range []string{"fap_radio_channel", "i_description"} {
		if name == primary {
			continue
		}
		optional, ok := supplementBindings(fortiAPClass, []string{name}, c.Directory)
		if !ok {
			continue
		}
		col, e := c.input(ctx, optional[name])
		if col.Completion == Unsupported && (e == nil || model.Only(e, ErrUnsupported)) {
			continue
		}
		snap.observe(name, col, e)
	}
	snap.mapRadios()
	for _, batch := range extras {
		optional, ok := supplementBindings(fortiAPClass, batch, c.Directory)
		if !ok {
			continue
		}
		for _, name := range batch {
			col, err := c.input(ctx, optional[name])
			if col.Completion == Unsupported && (err == nil || model.Only(err, ErrUnsupported)) {
				break
			}
			snap.observe(name, col, err)
		}
	}
	return snap
}

func (f *fortiSnapshot) observe(name string, s Sample[sourceData], err error) {
	if err != nil || s.Completion != Complete {
		if f.issue == nil {
			f.issue = fmt.Errorf("%s: %w", name, errors.Join(ErrIncomplete, err))
		}
		f.status = Partial
		if f.incomplete == nil {
			f.incomplete = make(map[string]bool)
		}
		f.incomplete[name] = true
	}
	f.inputs[name] = s.Data
}

func (f *fortiSnapshot) invalid(idx Index) {
	if f.issue == nil {
		f.issue = fmt.Errorf("%s.%s: %w", f.source, idx, errors.Join(ErrIncomplete, ErrMalformed))
	}
	f.status = Partial
}

func (c *Client) fortiRadios(ctx context.Context) (Sample[[]Radio], error) {
	ctx = c.Observation(ctx)
	snap := c.fortiRead(ctx, "fap_radio_channel", []string{"fap_version"}, []string{"fap_serial"})
	rows := snap.radioInventory()
	return Sample[[]Radio]{Data: rows, ObservedAt: c.SnapshotTime(), Completion: snap.status}, snap.issue
}

func (f *fortiSnapshot) radioInventory() []Radio {
	var rows []Radio
	info := f.inventory()
	for _, slot := range SortedIndices(f.inputs["fap_radio_channel"].Rows) {
		id := f.radios[slot]
		ch := f.inputs["fap_radio_channel"].Rows[slot]
		if componentOr(ch, "") == "" {
			continue
		}
		index, err := ParseIfIndex(id)
		parts, e := indexParts(slot, 1)
		if id != "" && err != nil || e != nil {
			f.invalid(slot)
			continue
		}
		row := Radio{
			Key: slot, Source: f.source,
			Slot:      Field[uint32]{State: Present, Value: parts[0]},
			Interface: Field[IfIndex]{State: Present, Value: index},
			Name:      Field[string]{State: Present, Value: f.inputs["i_description"].Rows[id].Value.Text},
			Channel:   Field[string]{State: Present, Value: ch.Value.Text},
		}
		if id == "" || f.incomplete["i_description"] {
			row.Name = Field[string]{}
			row.Interface = Field[IfIndex]{State: Absent}
			if _, duplicate := f.ports["wifi"+string(slot)]; duplicate {
				row.Interface.State = Invalid
			}
			if _, known := f.inputs["i_description"]; !known || f.incomplete["i_description"] {
				row.Interface.State = Unknown
			}
		}
		if _, known := f.inputs["fap_version"]; known && !f.incomplete["fap_version"] {
			row.Model = info.Model
		}
		if _, known := f.inputs["fap_serial"]; known && !f.incomplete["fap_serial"] {
			row.Serial = info.SerialCandidate
		}
		rows = append(rows, row)
	}
	return rows
}

func (c *Client) fortiStations(ctx context.Context) (Sample[[]Association], error) {
	ctx = c.Observation(ctx)
	snap := c.fortiRead(ctx, "fap_sta_ssid", []string{"fap_sta_vlan"}, []string{"fap_vap_ssid", "i_mac"})
	rows := snap.associations()
	return Sample[[]Association]{Data: rows, ObservedAt: c.SnapshotTime(), Completion: snap.status}, snap.issue
}

func (f *fortiSnapshot) associations() []Association {
	var rows []Association
	bssids := make(componentFields)
	f.ssids(bssids)
	ssids := f.inputs["fap_sta_ssid"].Rows
	for _, idx := range SortedIndices(ssids) {
		sta, ok := f.station(idx)
		if !ok {
			f.invalid(idx)
			continue
		}

		row := Association{Key: idx, Source: f.source, Station: sta.mac, Slot: Field[uint32]{State: Present, Value: sta.slot}}
		text := ssids[idx].Value
		payload := []byte(text.Text)
		if text.Raw.Kind == Octets {
			payload = bytes.Clone(text.Raw.Bytes)
		}
		row.SSID = Field[[]byte]{State: ssids[idx].State, Value: payload}
		row.VLAN = f.vlan(idx)
		if sta.port != "" && !f.incomplete["i_description"] {
			row.BSSID = f.bssid(idx, bssids[sta.port+"."+sta.wlan])
		}
		rows = append(rows, row)
	}
	return rows
}

func (f *fortiSnapshot) vlan(idx Index) Field[uint32] {
	const col = "fap_sta_vlan"
	vlans, known := f.inputs[col]
	if !known {
		return Field[uint32]{}
	}
	val := vlans.Rows[idx]
	if val.State != Present {
		if f.incomplete[col] {
			return Field[uint32]{State: val.State}
		}
		return Field[uint32]{State: Absent}
	}
	n, e := strconv.ParseUint(val.Value.Text, 10, 32)
	if e != nil {
		f.invalid(idx)
		return Field[uint32]{State: Invalid}
	}
	return Field[uint32]{State: Present, Value: uint32(n)}
}

func (f *fortiSnapshot) bssid(idx Index, cell Field[sourceValue]) Field[net.HardwareAddr] {
	if _, known := f.inputs["i_mac"]; !known {
		return Field[net.HardwareAddr]{}
	}
	if cell.State != Present {
		if f.incomplete["i_mac"] || f.incomplete["fap_vap_ssid"] {
			return Field[net.HardwareAddr]{}
		}
		return Field[net.HardwareAddr]{State: Absent}
	}
	mac, e := net.ParseMAC(cell.Value.Text)
	if e != nil || len(mac) != 6 {
		f.invalid(idx)
		return Field[net.HardwareAddr]{State: Invalid}
	}
	return Field[net.HardwareAddr]{State: Present, Value: mac}
}
