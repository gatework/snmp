package driver

import (
	"context"
	"math"
	"net/netip"

	"github.com/gatework/snmp/internal/routing"
)

const (
	ospfNbr             = "OSPF-MIB::ospfNbr"
	ospfState    Symbol = ospfNbr + "State"
	ospfRouterID Symbol = ospfNbr + "RtrId"
	ospfPriority Symbol = ospfNbr + "Priority"
	ospfEvents   Symbol = ospfNbr + "Events"
	ospfQueue    Symbol = ospfNbr + "LsRetransQLen"

	ospfv3Nbr                = "OSPFV3-MIB::ospfv3Nbr"
	ospfv3State       Symbol = ospfv3Nbr + "State"
	ospfv3AddressType Symbol = ospfv3Nbr + "AddressType"
	ospfv3Address     Symbol = ospfv3Nbr + "Address"
	ospfv3Priority    Symbol = ospfv3Nbr + "Priority"
	ospfv3Events      Symbol = ospfv3Nbr + "Events"
	ospfv3Queue       Symbol = ospfv3Nbr + "LsRetransQLen"
)

// OSPFNeighbors joins only rows observed in the OSPFv2 neighbor state column.
func (c *Client) OSPFNeighbors(ctx context.Context) (Sample[[]routing.OSPFNeighbor], error) {
	if err := c.CheckOpen(ctx); err != nil {
		return Sample[[]routing.OSPFNeighbor]{}, err
	}
	ctx = c.Observation(ctx)
	t := project(ctx, c.reader, ospfState)
	t.load(ctx, ospfRouterID, ospfPriority, ospfEvents, ospfQueue)
	keys := t.keys()
	rows := make([]routing.OSPFNeighbor, 0, len(keys))
	for _, k := range keys {
		state := t.cell(ospfState, k, decodeOSPFState)
		if state.State == Absent || state.State == Unknown {
			continue
		}
		// The catalog validated four address octets and InterfaceIndexOrZero.
		parts, err := indexParts(k, 5)
		if err != nil {
			t.invalid(ospfState, k)
			continue
		}
		rows = append(rows, routing.OSPFNeighbor{
			Scope: c.scope, Source: t.primary, Index: k,
			Address:               netip.AddrFrom4([4]byte{byte(parts[0]), byte(parts[1]), byte(parts[2]), byte(parts[3])}),
			AddressLessIndex:      IfIndex(parts[4]),
			RouterID:              t.cell(ospfRouterID, k, decodeRouterID),
			State:                 state,
			Priority:              t.cell(ospfPriority, k, decodeOSPFPriority),
			Events:                t.number(ospfEvents, k),
			RetransmitQueueLength: t.number(ospfQueue, k),
		})
	}
	return t.finish(rows)
}

// OSPFv3Neighbors reads the three non-accessible index components from
// each validated suffix. No GET is issued for those objects.
func (c *Client) OSPFv3Neighbors(ctx context.Context) (Sample[[]routing.OSPFv3Neighbor], error) {
	if err := c.CheckOpen(ctx); err != nil {
		return Sample[[]routing.OSPFv3Neighbor]{}, err
	}
	ctx = c.Observation(ctx)
	t := project(ctx, c.reader, ospfv3State)
	t.load(ctx, ospfv3AddressType, ospfv3Address, ospfv3Priority, ospfv3Events, ospfv3Queue)
	keys := t.keys()
	rows := make([]routing.OSPFv3Neighbor, 0, len(keys))
	for _, k := range keys {
		state := t.cell(ospfv3State, k, decodeOSPFState)
		if state.State == Absent || state.State == Unknown {
			continue
		}
		parts, err := indexParts(k, 3)
		if err != nil {
			t.invalid(ospfv3State, k)
			continue
		}
		rows = append(rows, routing.OSPFv3Neighbor{
			Scope: c.scope, Source: t.primary, Index: k,
			Interface: IfIndex(parts[0]), InstanceID: uint8(parts[1]), RouterID: parts[2],
			Address:               t.ospfv3NeighborAddress(k),
			State:                 state,
			Priority:              t.cell(ospfv3Priority, k, decodeOSPFPriority),
			Events:                t.number(ospfv3Events, k),
			RetransmitQueueLength: t.number(ospfv3Queue, k),
		})
	}
	return t.finish(rows)
}

func decodeOSPFState(v Value) (routing.OSPFState, error) {
	n, err := unsigned32(v)
	if err != nil || n < uint32(routing.OSPFDown) || n > uint32(routing.OSPFFull) {
		return 0, ErrMalformed
	}
	return routing.OSPFState(n), nil
}

func decodeOSPFPriority(v Value) (uint8, error) {
	n, err := unsigned32(v)
	if err != nil || n > math.MaxUint8 {
		return 0, ErrMalformed
	}
	return uint8(n), nil
}

// OSPFV3-MIB specifies ipv6(2) without a zone. Octets alone do not
// establish the address family, even when their length happens to match.
func (t *projection) ospfv3NeighborAddress(k Index) Field[netip.Addr] {
	family := t.number(ospfv3AddressType, k)
	if family.State == Present && family.Value != 2 {
		t.invalid(ospfv3AddressType, k)
		return Field[netip.Addr]{State: Invalid}
	}
	addr := t.cell(ospfv3Address, k, func(v Value) (netip.Addr, error) {
		if v.Kind != Octets || len(v.Bytes) != 16 {
			return netip.Addr{}, ErrMalformed
		}
		return netip.AddrFrom16([16]byte(v.Bytes)), nil
	})
	switch {
	case family.State == Invalid || addr.State == Invalid:
		return Field[netip.Addr]{State: Invalid}
	case family.State == Unknown || addr.State == Unknown:
		return Field[netip.Addr]{}
	case family.State == Absent && addr.State == Present:
		t.invalid(ospfv3AddressType, k)
		return Field[netip.Addr]{State: Invalid}
	default:
		return addr
	}
}
