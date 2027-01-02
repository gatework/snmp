package neighbors

import "github.com/gatework/snmp/internal/model"

// DefaultProtocols returns a new slice per call. A driver may use CDP or
// SONMP alone, so LLDP is not prefixed unconditionally.
func DefaultProtocols(id string) []NeighborProtocol {
	switch id {
	case "amap":
		return []NeighborProtocol{AMAP}
	case "cdp", "layer2.airespace":
		return []NeighborProtocol{CDP}
	case "edp":
		return []NeighborProtocol{EDP}
	case "fdp":
		return []NeighborProtocol{FDP}
	case "layer2.centillion", "sonmp":
		return []NeighborProtocol{SONMP}
	case "layer3.alcatellucent":
		return []NeighborProtocol{LLDP, AMAP}
	case "layer3.meraki", "layer2.aironet", "layer2.c1900", "layer2.c2900", "layer2.catalyst", "layer2.cisco", "layer2.ciscosb",
		"layer2.hp", "layer2.hp4000", "layer3.c3550", "layer3.c4000", "layer3.c6500", "layer3.c9800",
		"layer3.cisco", "layer3.ciscoswitch", "layer3.enterasys", "layer3.nexus":
		return []NeighborProtocol{LLDP, CDP}
	case "layer3.extreme":
		return []NeighborProtocol{LLDP, EDP}
	case "layer3.foundry", "layer3.hp9300":
		return []NeighborProtocol{LLDP, FDP}
	case "layer3.mikrotik":
		return []NeighborProtocol{LLDP, MNDP}
	case "layer1.bayhub", "layer2.baystack", "layer2.n2270", "layer2.nap222x", "layer3.n1600", "layer3.passport":
		return []NeighborProtocol{LLDP, SONMP}
	default:
		return []NeighborProtocol{LLDP}
	}
}

// Numbering maps known SONMP slot layouts to interface indices.
type Numbering struct {
	width, firstSlot int64
}

// Profile selects the policies for resolving a neighbor’s local port.
type Profile struct {
	BridgeLLDP    bool
	SplitTimeMark bool // SONiC LLDPv1 may use a separate clock for management rows.
	HPFDP         bool
	SONMP         Numbering
}

// ForDriver returns the device-specific numbering policies.
func ForDriver(id string) Profile {
	s := Profile{SplitTimeMark: id == "layer3.sonic", BridgeLLDP: id == "layer3.arista", HPFDP: id == "layer3.hp9300"}
	switch id {
	case "layer2.baystack", "layer1.bayhub", "layer3.passport":
		// These devices require chassis and software evidence. Do not guess.
	case "layer2.centillion", "layer2.n2270":
		s.SONMP = Numbering{width: 256}
	case "layer3.n1600":
		s.SONMP = Numbering{width: 64, firstSlot: 1}
	default:
		s.SONMP = Numbering{width: 32, firstSlot: 1}
	}
	return s
}

// InterfaceIndex applies constant numbering schemes to simple physical ports. Baystack,
// Bayhub and Passport require model, software or stack evidence not present
// in the topology table. An unknown ifIndex is safer than a false assignment.
func (layout Numbering) InterfaceIndex(slot, port, sub int64) model.Field[model.IfIndex] {
	if sub != 0 || layout.width == 0 || slot < layout.firstSlot || port < 1 || port > layout.width {
		return model.Field[model.IfIndex]{}
	}
	if slot-layout.firstSlot > (2147483647-port)/layout.width {
		return model.Field[model.IfIndex]{}
	}
	return model.Field[model.IfIndex]{State: model.Present, Value: model.IfIndex((slot-layout.firstSlot)*layout.width + port)}
}

const (
	// LLDP selects LLDP-MIB with an LLDP-V2-MIB fallback.
	LLDP NeighborProtocol = "lldp"
	// CDP explicitly selects CISCO-CDP-MIB.
	CDP NeighborProtocol = "cdp"
)

const (
	// AMAP joins Alcatel connections to nonzero addresses by remote MAC.
	AMAP NeighborProtocol = "amap"
	// EDP reads Extreme neighbors, retaining each VLAN-address index.
	EDP NeighborProtocol = "edp"
	// FDP reads the Foundry discovery cache, which may include CDP entries.
	FDP NeighborProtocol = "fdp"
	// SONMP reads Nortel topology, falling back to the enhanced table.
	SONMP NeighborProtocol = "sonmp"
	// MNDP reads MikroTik's shared neighbor table. It can also contain LLDP
	// and CDP peers. Cross-protocol deduplication belongs to the consumer.
	MNDP NeighborProtocol = "mndp"
)
