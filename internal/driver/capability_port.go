package driver

import (
	"context"
	"fmt"
	"time"

	"github.com/gatework/snmp/internal/ports"
)

// PortState retains numeric IANA types and status codes, including codes
// unknown to this library. Physical addresses need not be Ethernet MACs.
type PortState = ports.PortState

// PortStates reads port state independently of interface names and rates.
func (c *Client) PortStates(ctx context.Context) (Sample[[]PortState], error) {
	ctx = c.operation(ctx)
	return c.portStates(ctx, project(ctx, c.reader, ifIndex))
}

// StatesFor joins secondary columns to the validated interface set even if
// the original ifIndex walk could not be cached.
func (c *Client) StatesFor(ctx context.Context, rows []Interface, at time.Time) (Sample[[]PortState], error) {
	keys := make(map[Index]Field[Value], len(rows))
	for _, row := range rows {
		keys[numberKey(uint32(row.Index))] = Field[Value]{State: Present, Value: Value{Kind: Unsigned, Uint: uint64(row.Index)}}
	}
	t := &projection{reader: c.reader, primary: ifIndex, observed: at, columns: map[Symbol]Sample[map[Index]Field[Value]]{ifIndex: {Data: keys, Completion: Complete, ObservedAt: at}}}
	return c.portStates(c.operation(ctx), t)
}

func (c *Client) portStates(ctx context.Context, t *projection) (Sample[[]PortState], error) {
	t.load(ctx, ifType, ifMtu, ifAdminStatus, ifOperStatus, ifLastChange, ifPhysAddress)
	base := make(map[Index]Field[uint32], len(t.columns[ifIndex].Data))
	for k := range t.columns[ifIndex].Data {
		base[k] = Field[uint32]{}
	}
	var modes map[Index]Field[string]
	if len(base) > 0 {
		modes = c.readTextColumn(ctx, "ports.duplex", base, &t.issues)
	}
	var rows []PortState
	for _, k := range t.keys() {
		idx, ok := t.validPort(k)
		if !ok {
			continue
		}
		rows = append(rows, PortState{
			Index: idx, Type: t.number(ifType, k), MTU: t.number(ifMtu, k),
			AdminStatus: t.number(ifAdminStatus, k), OperStatus: t.number(ifOperStatus, k),
			LastChangeTicks: t.number(ifLastChange, k), Duplex: operationalDuplex(modes[k]),
			PhysicalAddress: t.octets(ifPhysAddress, k),
		})
	}
	return finishProjection(t, rows)
}

func (t *projection) validPort(k Index) (IfIndex, bool) {
	idx, err := ParseIfIndex(k)
	if err != nil || t.port(ifIndex, k).Value != idx {
		t.invalid(ifIndex, k)
		return 0, false
	}
	return idx, true
}

// Counter preserves the precision of one IF-MIB counter. Width is in bits.
type Counter = ports.Counter

// TrafficCounters records one direction of interface traffic.
type TrafficCounters = ports.TrafficCounters

// InterfaceCounters is a raw snapshot. Rates require a second observation
// and a check for counter discontinuity and device restart.
type InterfaceCounters = ports.InterfaceCounters

// Counters reads all interfaces, or filters the projection by ifIndex.
// Each high-capacity counter falls back independently on explicit absence.
func (c *Client) Counters(ctx context.Context, selection ...IfIndex) (Sample[[]InterfaceCounters], error) {
	ctx = c.operation(ctx)
	selected := make(map[IfIndex]bool, len(selection))
	for _, i := range selection {
		if !portNumber(uint32(i)) {
			return Sample[[]InterfaceCounters]{}, fmt.Errorf("ifIndex %d: %w", i, ErrMalformed)
		}
		selected[i] = true
	}
	t := project(ctx, c.reader, ifIndex)
	var keys []Index
	for _, k := range t.keys() {
		if i, ok := t.validPort(k); ok && (len(selected) == 0 || selected[i]) {
			keys = append(keys, k)
		}
	}
	if len(keys) > 0 {
		t.load(ctx, ifInErrors, ifOutErrors, ifInDiscards, ifOutDiscards, ifInUnknownProtos, ifCounterDiscontinuityTime)
		t.loadCounters(ctx, keys)
	}
	var rows []InterfaceCounters
	for _, k := range keys {
		rows = append(rows, InterfaceCounters{
			Index: t.port(ifIndex, k).Value, DiscontinuityTicks: t.number(ifCounterDiscontinuityTime, k),
			UnknownProtocols: t.number(ifInUnknownProtos, k),
			In: TrafficCounters{
				Octets: t.counter(k, ifHCInOctets, ifInOctets), Unicast: t.counter(k, ifHCInUcastPkts, ifInUcastPkts),
				Broadcast: t.counter(k, ifHCInBroadcastPkts, ifInBroadcastPkts), Multicast: t.counter(k, ifHCInMulticastPkts, ifInMulticastPkts),
				Errors: t.number(ifInErrors, k), Discards: t.number(ifInDiscards, k),
			},
			Out: TrafficCounters{
				Octets: t.counter(k, ifHCOutOctets, ifOutOctets), Unicast: t.counter(k, ifHCOutUcastPkts, ifOutUcastPkts),
				Broadcast: t.counter(k, ifHCOutBroadcastPkts, ifOutBroadcastPkts), Multicast: t.counter(k, ifHCOutMulticastPkts, ifOutMulticastPkts),
				Errors: t.number(ifOutErrors, k), Discards: t.number(ifOutDiscards, k),
			},
		})
	}
	return finishProjection(t, rows)
}

func (t *projection) loadCounters(ctx context.Context, keys []Index) {
	for _, pair := range [][2]Symbol{
		{ifHCInOctets, ifInOctets}, {ifHCOutOctets, ifOutOctets},
		{ifHCInUcastPkts, ifInUcastPkts}, {ifHCOutUcastPkts, ifOutUcastPkts},
		{ifHCInMulticastPkts, ifInMulticastPkts}, {ifHCOutMulticastPkts, ifOutMulticastPkts},
		{ifHCInBroadcastPkts, ifInBroadcastPkts}, {ifHCOutBroadcastPkts, ifOutBroadcastPkts},
	} {
		t.load(ctx, pair[0])
		for _, k := range keys {
			if t.raw(pair[0], k).State == Absent || t.columns[pair[0]].Completion == Unsupported {
				t.load(ctx, pair[1])
				break
			}
		}
	}
}

func (t *projection) counter(k Index, high, low Symbol) Field[Counter] {
	n := cell(t, high, k, Uint64)
	if n.State == Absent || t.columns[high].Completion == Unsupported {
		lowValue := t.number(low, k)
		return Field[Counter]{State: lowValue.State, Value: Counter{Width: 32, Value: uint64(lowValue.Value)}}
	}
	return Field[Counter]{State: n.State, Value: Counter{Width: 64, Value: n.Value}}
}

func operationalDuplex(raw Field[string]) Field[ports.Duplex] {
	if raw.State != Present {
		return Field[ports.Duplex]{State: raw.State}
	}
	switch raw.Value {
	case "full", "half":
		return Field[ports.Duplex]{State: Present, Value: ports.Duplex(raw.Value)}
	case "unknown":
		return Field[ports.Duplex]{State: Unknown}
	default:
		return Field[ports.Duplex]{State: Invalid}
	}
}
