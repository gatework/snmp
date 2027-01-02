// Package neighbors defines typed observations for one management scope.
package neighbors

import (
	"net/netip"
	"slices"

	"github.com/gatework/snmp/internal/model"
)

// Neighbor retains the original protocol-specific identity. Chassis and
// port identifiers can be binary, so they are not coerced into text.
type Neighbor struct {
	Protocol NeighborProtocol
	Key      model.Index
	Source   model.Symbol
	Remote   RemoteIndex
	// NearestBridge is populated for LLDPv2 only when the destination
	// table unambiguously identifies the row's agent.
	NearestBridge                            model.Field[bool]
	Interface                                model.Field[model.IfIndex]
	InterfaceSource                          model.Symbol
	Inferred                                 bool
	ChassisID, PortID                        model.Field[[]byte]
	ChassisSubtype, PortSubtype              model.Field[uint32]
	Name, Platform, Version, PortDescription model.Field[string]
	Capabilities, EnabledCapabilities        model.Field[[]byte]
	// ManagementKey is the remote-index prefix of the LLDP address rows.
	// ManagementInferred is independent of local interface inference.
	ManagementKey       model.Index
	ManagementInferred  bool
	ManagementAddresses []netip.Addr
	ManagementMACs      [][6]byte
}

// NeighborProtocol selects a neighbor discovery protocol.
type NeighborProtocol string

// RemoteIndex represents a versioned LLDP remote entry.
type RemoteIndex struct {
	TimeMark, Port, Agent, Remote uint32
	V2                            bool
}

// Clone makes all octets and address lists independent of this observation.
func (n Neighbor) Clone() Neighbor {
	n.ChassisID.Value = slices.Clone(n.ChassisID.Value)
	n.PortID.Value = slices.Clone(n.PortID.Value)
	n.Capabilities.Value = slices.Clone(n.Capabilities.Value)
	n.EnabledCapabilities.Value = slices.Clone(n.EnabledCapabilities.Value)
	n.ManagementAddresses = slices.Clone(n.ManagementAddresses)
	n.ManagementMACs = slices.Clone(n.ManagementMACs)
	return n
}
