package routing

import (
	"net/netip"
	"strconv"

	"github.com/gatework/snmp/internal/model"
)

// OSPFState is the common OSPFv2 and OSPFv3 neighbor state enumeration.
type OSPFState uint8

// Neighbor state codes follow ospfNbrState and ospfv3NbrState.
const (
	OSPFDown OSPFState = iota + 1
	OSPFAttempt
	OSPFInit
	OSPFTwoWay
	OSPFExchangeStart
	OSPFExchange
	OSPFLoading
	OSPFFull
)

// String returns the label from the MIB or the unknown numeric value.
func (s OSPFState) String() string {
	labels := [...]string{"", "down", "attempt", "init", "twoWay", "exchangeStart", "exchange", "loading", "full"}
	if s >= OSPFDown && s <= OSPFFull {
		return labels[s]
	}
	return strconv.Itoa(int(s))
}

// OSPFNeighbor records one OSPF-MIB neighbor and the complete row suffix.
type OSPFNeighbor struct {
	Scope                 string // Protocol context.
	Source                model.Symbol
	Index                 model.Index
	Address               netip.Addr
	AddressLessIndex      model.IfIndex // Zero for numbered interfaces.
	RouterID              model.Field[netip.Addr]
	State                 model.Field[OSPFState]
	Priority              model.Field[uint8]
	Events                model.Field[uint32] // Counter32 of state changes or errors.
	RetransmitQueueLength model.Field[uint32]
}

// OSPFv3Neighbor retains the local link and instance from the OSPFV3-MIB
// index. The unsigned router ID is independent of the neighbor's IPv6 address.
type OSPFv3Neighbor struct {
	Scope                 string // Protocol context.
	Source                model.Symbol
	Index                 model.Index
	Interface             model.IfIndex
	InstanceID            uint8
	RouterID              uint32
	Address               model.Field[netip.Addr]
	State                 model.Field[OSPFState]
	Priority              model.Field[uint8]
	Events                model.Field[uint32] // Counter32 of state changes or errors.
	RetransmitQueueLength model.Field[uint32]
}
