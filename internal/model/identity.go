package model

// IfIndex identifies one interface within a management context.
type IfIndex uint32

// BridgePort is a local bridge port number, disjoint from interface indexes.
type BridgePort uint32

// VLANID is a programmable IEEE 802.1Q VLAN number.
type VLANID uint16

// MAUIndex is a medium attachment unit number within an interface.
type MAUIndex uint32

// Duplex is a transmission mode.
type Duplex string

// VLANIndex identifies an observed VLAN, including local indexes beyond 4094.
type VLANIndex uint32
