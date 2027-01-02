package snmp

import (
	"context"

	"github.com/gatework/snmp/internal/ports"
)

// Ports reads interfaces and their related state.
type Ports struct{ d *Device }

// Port is a value snapshot, detached from the transport.
type Port = ports.Port

// List returns the interfaces observed in this management context.
func (p Ports) List(ctx context.Context) (Sample[[]Port], error) { return p.d.engine.Interfaces(ctx) }

// Get checks the selected identity column (ifIndex, or the ifDescr key on
// SONiC) before reading the port's fields. Standard sources
// use exact GETs. A profile mapping another index may need a table join.
func (p Ports) Get(ctx context.Context, id IfIndex) (Sample[Port], error) {
	return p.d.engine.Interface(ctx, id)
}

// States reports administrative and operational state independently.
func (p Ports) States(ctx context.Context) (Sample[[]PortState], error) {
	return p.d.engine.PortStates(ctx)
}

// Counters selects all interfaces or the supplied ifIndexes.
func (p Ports) Counters(ctx context.Context, ids ...IfIndex) (Sample[[]InterfaceCounters], error) {
	return p.d.engine.Counters(ctx, ids...)
}

// Power reports measured and negotiated PoE with their measurement units.
func (p Ports) Power(ctx context.Context) (Sample[[]PowerPort], error) { return p.d.engine.Power(ctx) }

// Authentication reads access-control observations for each port.
func (p Ports) Authentication(ctx context.Context) (Sample[[]AccessPort], error) {
	return p.d.engine.AccessState(ctx)
}

// PortObservation keeps coverage for each related table. A failed or
// unavailable relation does not erase an observed port or sibling rows.
type PortObservation struct {
	Port        Port
	State       Sample[PortState]
	Media       Sample[[]Media]
	Stack       Sample[[]StackLink]
	Groups      Sample[[]LinkGroup]
	Memberships Sample[[]Membership]
	Neighbors   Sample[[]Neighbor]
	Forwarding  Sample[[]ForwardingEntry]
}

func selectRows[T any](s Sample[[]T], keep func(T) bool) Sample[[]T] {
	rows := make([]T, 0)
	for _, v := range s.Data {
		if keep(v) {
			rows = append(rows, v)
		}
	}
	s.Data = rows
	return s
}

// Observe reads all relations for one port. Use Snapshot for repeated lookups.
func (p Ports) Observe(ctx context.Context, id IfIndex) (Sample[PortObservation], error) {
	if id == 0 || id > 2147483647 {
		return Sample[PortObservation]{}, ErrMalformed
	}
	snap, err := p.Snapshot(ctx, PortQuery{State: true, Media: true, Stack: true, Groups: true, VLANs: true, Neighbors: true, Forwarding: true})
	row, ok := snap.Data.Observation(id)
	if !ok && err == nil && snap.Completion == Complete {
		err = ErrMissing
	}
	return Sample[PortObservation]{Data: row, Completion: snap.Completion, ObservedAt: snap.ObservedAt}, err
}

// Ignored returns ifIndexes excluded by the active profile's port rules.
// Port listings always retain the full set, including ignored rows.
func (p Ports) Ignored(ctx context.Context) (Sample[[]IfIndex], error) {
	return p.d.engine.IgnoredPorts(ctx)
}
