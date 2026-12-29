package ports

import "github.com/gatework/snmp/internal/model"

// PortState retains numeric IANA types and status codes, including codes
// unknown to this library. Physical addresses need not be Ethernet MACs.
type PortState struct {
	Index                                               model.IfIndex
	Type, MTU, AdminStatus, OperStatus, LastChangeTicks model.Field[uint32]
	Duplex                                              model.Field[Duplex]
	PhysicalAddress                                     model.Field[[]byte]
}

// Counter preserves the precision of one IF-MIB counter. Width is in bits.
type Counter struct {
	Value uint64
	Width uint8
}

// TrafficCounters records one direction of interface traffic.
type TrafficCounters struct {
	Octets, Unicast, Multicast, Broadcast model.Field[Counter]
	Errors, Discards                      model.Field[uint32]
}

// InterfaceCounters is a raw snapshot. Rates require a second observation
// and a check for counter discontinuity and device restart.
type InterfaceCounters struct {
	Index                                model.IfIndex
	In, Out                              TrafficCounters
	UnknownProtocols, DiscontinuityTicks model.Field[uint32]
}

// PowerPort reports PSE port data. Class is the IEEE class number. Group
// power is shared across ports and must not be added once per port.
type PowerPort struct {
	Key                        model.Index
	Source                     model.Symbol
	Group, Port                uint32
	Interface                  model.Field[model.IfIndex]
	Admin, Detection, Class    model.Field[uint32]
	VendorStatus               model.Field[string]
	GroupWatts, GroupUsedWatts model.Field[uint32]
	// Milliwatts measures draw. Negotiation and the IEEE class ceiling
	// are independent observations and must never fill a missing measurement.
	Milliwatts, NegotiatedMilliwatts, ClassLimitMilliwatts model.Field[uint32]
	AllocatedMilliwatts, ConfiguredLimitMilliwatts         model.Field[uint32]
	ConfiguredClass                                        model.Field[uint32]
}

// AccessPort uses the IEEE8021-PAE-MIB InterfaceIndex syntax.
type AccessPort struct {
	Interface                                model.IfIndex
	Port                                     uint32
	AuthenticatorState, ControlledPortStatus model.Field[uint32]
}
