package driver

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"unicode"
	"unicode/utf8"

	"github.com/gatework/snmp/internal/collect"
	"github.com/gatework/snmp/internal/model"
	"github.com/gatework/snmp/internal/ports"
	"github.com/gatework/snmp/internal/query"
)

type counterSpec struct {
	metric    ports.CounterMetric
	high, low Symbol
}

var counterColumns = [...]counterSpec{
	{ports.InOctets, ifHCInOctets, ifInOctets}, {ports.OutOctets, ifHCOutOctets, ifOutOctets},
	{ports.InUnicast, ifHCInUcastPkts, ifInUcastPkts}, {ports.OutUnicast, ifHCOutUcastPkts, ifOutUcastPkts},
	{ports.InBroadcast, ifHCInBroadcastPkts, ifInBroadcastPkts}, {ports.OutBroadcast, ifHCOutBroadcastPkts, ifOutBroadcastPkts},
	{ports.InMulticast, ifHCInMulticastPkts, ifInMulticastPkts}, {ports.OutMulticast, ifHCOutMulticastPkts, ifOutMulticastPkts},
	{ports.InErrors, "", ifInErrors}, {ports.OutErrors, "", ifOutErrors},
	{ports.InDiscards, "", ifInDiscards}, {ports.OutDiscards, "", ifOutDiscards}, {ports.InUnknownProtocols, "", ifInUnknownProtos},
}

// ValidCounterSources checks that a serialized snapshot has the complete
// metric set and only the corresponding IF-MIB widths and source symbols.
func ValidCounterSources(readings []ports.CounterReading) bool {
	if len(readings) != len(counterColumns) {
		return false
	}
	for i, v := range readings {
		spec := counterColumns[i]
		if v.Metric != spec.metric || v.Source == "" {
			return false
		}
		if v.Source == spec.low && v.Counter.Value.Width == 32 && v.Counter.Value.Value <= 1<<32-1 {
			continue
		}
		if v.Source != spec.high || v.Counter.Value.Width != 64 {
			return false
		}
	}
	return true
}

// Counters reads raw IF-MIB values without requesting additional identity
// or uptime evidence. Selected interfaces use exact instances.
func (c *Client) Counters(ctx context.Context, selection ...IfIndex) (Sample[[]InterfaceCounters], error) {
	capture, err := c.CaptureCounters(ctx, selection, false)
	out := Sample[[]InterfaceCounters]{Completion: capture.Completion, ObservedAt: capture.Started, Data: make([]InterfaceCounters, len(capture.Rows))}
	for i, p := range capture.Rows {
		out.Data[i] = p.Legacy()
	}
	return out, err
}

// CaptureCounters brackets the metrics with independent identity, uptime
// and discontinuity reads. Fresh operations keep the original wire budget.
func (c *Client) CaptureCounters(ctx context.Context, selection []IfIndex, guarded bool) (ports.Capture, error) {
	var out ports.Capture
	for _, id := range selection {
		if !portNumber(uint32(id)) {
			return out, ErrMalformed
		}
	}
	if err := c.CheckOpen(ctx); err != nil {
		return out, err
	}
	ids := slices.Clone(selection)
	slices.Sort(ids)
	ids = slices.Compact(ids)
	ctx, op := c.session.Bind(c.operation(ctx))
	out.Started = c.SnapshotTime()
	read := counterReader{client: c, reader: op, exact: len(ids) > 0}
	if guarded {
		// Collection runs counters first. Share these columns with later projections.
		out.StartTicks = read.uptime(ctx)
	}
	idx := read.column(ctx, ifIndex, ids)
	out.Rows, out.IndexCompletion = read.interfaces(idx)
	keys := make([]IfIndex, len(out.Rows))
	for i := range out.Rows {
		keys[i] = out.Rows[i].Index
	}
	if len(keys) > 0 {
		read.guards(ctx, keys, out.Rows, guarded, false)
		for _, spec := range counterColumns {
			read.metric(ctx, keys, out.Rows, spec)
		}
	}
	if guarded {
		read.reader = op.Fresh()
		if len(keys) > 0 {
			read.guards(ctx, keys, out.Rows, true, true)
		}
		out.EndTicks = read.uptime(ctx)
	}
	out.Ended = c.SnapshotTime()
	out.Completion = out.IndexCompletion
	if err := errors.Join(ctx.Err(), errors.Join(read.issues...)); err != nil {
		out.Completion = Partial
		return out, errors.Join(ErrIncomplete, err)
	}
	if out.IndexCompletion == Unsupported {
		return out, ErrUnsupported
	}
	if out.IndexCompletion != Complete {
		return out, ErrIncomplete
	}
	return out, nil
}

type counterReader struct {
	client *Client
	reader *collect.Operation
	exact  bool
	issues []error
}

type counterColumn struct {
	data    map[Index]Field[Value]
	status  Completion
	perPort map[Index]Completion
}

func (col counterColumn) get(id IfIndex) (Field[Value], Completion) {
	k := numberKey(uint32(id))
	st := col.status
	if col.perPort != nil {
		st = col.perPort[k]
	}
	v, ok := col.data[k]
	if !ok && st == Complete {
		v.State = Absent
	}
	return v, st
}

func (r *counterReader) read(ctx context.Context, sym Symbol, key Index) Sample[map[Index]Field[Value]] {
	if ctx.Err() != nil {
		return Sample[map[Index]Field[Value]]{}
	}
	col, err := query.ReadLeaf(ctx, r.reader, r.client.Directory, sym, query.Selection{Exact: key})
	// Readers can return cells before failing without a final observation.
	// Preserve the source error (including replay coverage misses). In a
	// persisted sample an observed, uncertified column is always partial.
	if col.Completion == Unverified && len(col.Data) > 0 {
		col.Completion = Partial
	}
	if err != nil && !(col.Completion == Unsupported && model.Only(err, ErrUnsupported)) {
		r.issues = append(r.issues, fmt.Errorf("%s.%s: %w", sym, key, err))
	}
	return col
}

func (r *counterReader) column(ctx context.Context, sym Symbol, keys []IfIndex) counterColumn {
	if !r.exact {
		s := r.read(ctx, sym, "")
		return counterColumn{data: s.Data, status: s.Completion}
	}
	limit := r.reader.ColumnLimit()
	size := len(keys)
	if limit > 0 {
		size = min(size, limit)
	}
	col := counterColumn{data: make(map[Index]Field[Value], size), perPort: make(map[Index]Completion, size), status: Complete}
	for i, id := range keys {
		if ctx.Err() != nil {
			col.status = Partial
			break
		}
		key := numberKey(uint32(id))
		s := r.read(ctx, sym, key)
		if v, ok := s.Data[key]; ok && v.State != Absent {
			// Missing instances are not rows. An invalid response still
			// counts, just as it does on the walk path.
			if limit > 0 && len(col.data) >= limit {
				r.issues = append(r.issues, fmt.Errorf("%s.%s: %w", sym, key, ErrBudgetExceeded))
				col.status = Partial
				break
			}
			col.data[key] = v
		}
		col.perPort[key] = s.Completion
		if i == 0 {
			col.status = s.Completion
		} else if col.status != s.Completion {
			col.status = Partial
		}
	}
	return col
}

func (r *counterReader) interfaces(col counterColumn) ([]ports.PortCounters, Completion) {
	status := col.status
	rows := make([]ports.PortCounters, 0, len(col.data))
	for _, key := range SortedIndices(col.data) {
		raw := col.data[key]
		if raw.State == Absent {
			continue
		}
		id, err := ParseIfIndex(key)
		n, decodeErr := unsigned32(raw.Value)
		if raw.State != Present || err != nil || decodeErr != nil || uint32(id) != n {
			// A mismatched ifIndex can refer to a different observed row.
			// Retain the raw observations, but do not certify these identities.
			status = Partial
			r.issues = append(r.issues, fmt.Errorf("ifIndex.%s: %w", key, ErrMalformed))
			continue
		}
		rows = append(rows, ports.PortCounters{Index: id, Readings: make([]ports.CounterReading, 0, len(counterColumns)), GuardCompletion: Complete})
	}
	return rows, status
}

func (r *counterReader) uptime(ctx context.Context) Field[uint32] {
	col := r.read(ctx, "SNMPv2-MIB::sysUpTime", "")
	return tickValue(col.Data[""])
}

func tickValue(raw Field[Value]) Field[uint32] {
	if raw.State != Present {
		return Field[uint32]{State: raw.State}
	}
	n, err := unsigned32(raw.Value)
	if err != nil {
		return Field[uint32]{State: Invalid}
	}
	return Field[uint32]{State: Present, Value: n}
}

func nativeName(raw Field[Value]) Field[string] {
	if raw.State != Present {
		return Field[string]{State: raw.State}
	}
	if !utf8.Valid(raw.Value.Bytes) {
		return Field[string]{State: Invalid}
	}
	name := string(raw.Value.Bytes)
	for _, ch := range name {
		if unicode.IsControl(ch) {
			return Field[string]{State: Invalid}
		}
	}
	return Field[string]{State: Present, Value: name}
}

func (r *counterReader) guards(ctx context.Context, keys []IfIndex, rows []ports.PortCounters, guarded, after bool) {
	var names counterColumn
	if guarded {
		names = r.column(ctx, ifName, keys)
	}
	discontinuity := r.column(ctx, ifCounterDiscontinuityTime, keys)
	for i, id := range keys {
		p := &rows[i]
		raw, dc := discontinuity.get(id)
		name, nc := names.get(id)
		ticks := tickValue(raw)
		label := nativeName(name)
		if dc != Complete || guarded && nc != Complete {
			p.GuardCompletion = Partial
		}
		if label.State == Invalid {
			r.issues = append(r.issues, fmt.Errorf("ifName.%d: %w", id, ErrMalformed))
		}
		if after {
			p.NameAfter, p.DiscontinuityAfter = label, ticks
		} else {
			p.Name, p.DiscontinuityTicks = label, ticks
		}
	}
}

func useLow(raw Field[Value], status Completion) bool {
	return status == Unsupported || status == Complete && raw.State == Absent
}

func (r *counterReader) metric(ctx context.Context, keys []IfIndex, rows []ports.PortCounters, spec counterSpec) {
	var high, low counterColumn
	lowKeys := keys
	if spec.high != "" {
		high = r.column(ctx, spec.high, keys)
		lowKeys = nil
		for _, id := range keys {
			if useLow(high.get(id)) {
				lowKeys = append(lowKeys, id)
			}
		}
	}
	if len(lowKeys) > 0 {
		low = r.column(ctx, spec.low, lowKeys)
	}
	for i, id := range keys {
		raw, status := high.get(id)
		source, width := spec.high, uint8(64)
		if spec.high == "" || useLow(raw, status) {
			raw, status = low.get(id)
			source, width = spec.low, 32
		}
		counter := Field[Counter]{State: raw.State, Value: Counter{Width: width}}
		if raw.State == Present {
			n, err := Uint64(raw.Value)
			if err != nil || width == 32 && n > 1<<32-1 {
				counter.State = Invalid
				r.issues = append(r.issues, ErrMalformed)
			} else {
				counter.Value.Value = n
			}
		}
		rows[i].Readings = append(rows[i].Readings, ports.CounterReading{Metric: spec.metric, Source: source, Counter: counter, Completion: status})
	}
}
