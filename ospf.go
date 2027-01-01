package snmp

import (
	"context"

	"github.com/gatework/snmp/internal/routing"
)

// OSPFState is the neighbor state reported by OSPF-MIB and OSPFV3-MIB.
type OSPFState = routing.OSPFState

// OSPF neighbor states use the same numeric codes in both MIBs.
// Two-way is a normal steady state for some neighbors on a shared network.
const (
	OSPFDown          = routing.OSPFDown
	OSPFAttempt       = routing.OSPFAttempt
	OSPFInit          = routing.OSPFInit
	OSPFTwoWay        = routing.OSPFTwoWay
	OSPFExchangeStart = routing.OSPFExchangeStart
	OSPFExchange      = routing.OSPFExchange
	OSPFLoading       = routing.OSPFLoading
	OSPFFull          = routing.OSPFFull
)

// OSPFNeighbor is an OSPFv2 neighbor identified by its IPv4 source address
// and addressless interface index. Zero indicates a numbered interface.
type OSPFNeighbor = routing.OSPFNeighbor

// OSPFv3Neighbor identifies an OSPFv3 neighbor by local interface, interface
// instance and router ID. Its IPv6 address can be shared across links.
type OSPFv3Neighbor = routing.OSPFv3Neighbor

// OSPFNeighbors reads non-virtual OSPFv2 neighbors in this management
// context, in numeric INDEX order. Completion describes collection coverage.
func (r Routing) OSPFNeighbors(ctx context.Context) (Sample[[]OSPFNeighbor], error) {
	return r.d.engine.OSPFNeighbors(ctx)
}

// OSPFv3Neighbors reads non-virtual OSPFv3 neighbors in this management
// context. Compare addresses together with the corresponding interface.
func (r Routing) OSPFv3Neighbors(ctx context.Context) (Sample[[]OSPFv3Neighbor], error) {
	return r.d.engine.OSPFv3Neighbors(ctx)
}
