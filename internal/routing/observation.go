// Package routing defines typed observations for one management scope.
package routing

import (
	"net/netip"

	"github.com/gatework/snmp/internal/model"
)

// IPAddress represents one interface address in the client's management
// context. Prefix is the associated network, distinct from the host address.
type IPAddress struct {
	Scope       string // The management context that supplied this row.
	Key         model.Index
	Source      model.Symbol
	AddressType uint8 // InetAddressType distinguishes an absent zone from zone zero.
	Address     netip.Addr
	Zone        uint32
	Interface   model.Field[model.IfIndex]
	Prefix      model.Field[netip.Prefix]
	Type        model.Field[uint32]
}

// NeighborBinding is one ARP or neighbor-discovery entry. PhysicalAddress
// may be empty while resolution is in progress or non-Ethernet in length.
type NeighborBinding struct {
	Scope           string // The management context that supplied this row.
	Key             model.Index
	Source          model.Symbol
	Interface       model.IfIndex
	AddressType     uint8 // InetAddressType distinguishes an absent zone from zone zero.
	Address         netip.Addr
	Zone            uint32
	PhysicalAddress model.Field[[]byte]
	Type, State     model.Field[uint32]
	Valid           model.Field[bool] // IP-MIB active(1) or IPV6-MIB valid(1), where published.
}

// Route retains the whole path index to distinguish equal-cost next hops.
// An interface value of zero is valid for routes with no outgoing interface.
type Route struct {
	Scope                        string // The management context that supplied this row.
	Key                          model.Index
	Source                       model.Symbol
	Destination                  model.Field[netip.Prefix]
	DestinationZone, NextHopZone uint32
	NextHop                      model.Field[netip.Addr]
	Policy                       []uint32
	Interface                    model.Field[model.IfIndex]
	Protocol                     model.Field[uint32]
}

// Instance describes a VRF advertised by the current management context.
// Name is the raw instance name, including the empty default name. RD and
// route targets are opaque octet strings to support both binary and text.
type Instance struct {
	Scope                        string // The management context that supplied this listing.
	Name                         string
	Default                      bool
	Source                       model.Symbol
	Description                  model.Field[string]
	OperStatus                   model.Field[uint32]
	RD                           model.Field[[]byte]
	ImportTargets, ExportTargets [][]byte
	Interfaces                   []model.IfIndex
	ContextNames                 []string            // Management contexts explicitly mapped to this instance.
	Kind, ListedBy               string              // Instance class and origin in the VRF view.
	L3ISID, VRFID                model.Field[uint32] // Fabric service and agent-local VOSS identifiers.
	MemberSource                 model.Symbol
}

// VRFSubnet merges interface networks and connected routes within a VRF.
// Sources contains "address", "route", or both, in that order.
type VRFSubnet struct {
	Scope  string
	Name   string
	Prefix netip.Prefix
	// Interface is the unique address interface, or the unique connected
	// route interface if no address was observed. Ties remain unknown.
	Interface model.Field[model.IfIndex]
	// Interfaces contains all distinct, in-scope candidates in numeric order.
	Interfaces []model.IfIndex
	Sources    []string
}

// InetAddress is an RFC 4001 address with an optional numeric zone.
// AddressType preserves the distinction between an absent and a zero zone.
type InetAddress struct {
	AddressType uint8
	Address     netip.Addr
	Zone        uint32
}
