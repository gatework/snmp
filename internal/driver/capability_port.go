package driver

import (
	"context"
	"time"

	"github.com/gatework/snmp/internal/ports"
	"github.com/gatework/snmp/internal/query"
)

// PortState retains numeric IANA types and status codes, including codes
// unknown to this library. Physical addresses need not be Ethernet MACs.
type PortState = ports.PortState

// PortStates reads port state independently of interface names and rates.
func (c *Client) PortStates(ctx context.Context) (Sample[[]PortState], error) {
	ctx = c.operation(ctx)
	return c.portStates(ctx, project(ctx, c.reader, c.strategy(ctx).portIdentity))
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
	base := make(map[Index]Field[uint32], len(t.columns[t.primary].Data))
	for k := range t.columns[t.primary].Data {
		base[k] = Field[uint32]{}
	}
	var modes map[Index]Field[string]
	if len(base) > 0 {
		modes = c.readTextColumn(ctx, "ports.duplex", query.Selection{}, base, &t.issues, nil)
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
	return t.finish(rows)
}

func (t *projection) validPort(k Index) (IfIndex, bool) {
	idx, ok := portKey(t.primary, k, t.raw(t.primary, k))
	if !ok {
		t.invalid(t.primary, k)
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
