package driver

import (
	"context"
	"slices"

	"github.com/gatework/snmp/internal/neighbors"
	"github.com/gatework/snmp/internal/profile"
	"github.com/gatework/snmp/internal/query"
	"github.com/gatework/snmp/internal/schema"
	"github.com/gatework/snmp/internal/switching"
)

// Capabilities describes the active driver's collection strategy. Symbols name
// preferred MIB columns. An empty symbol disables the corresponding strategy.
// A device can omit an enabled table. Only a read establishes actual support.
type Capabilities struct {
	// Reads lists the selected providers and candidate sources by query.
	Reads                                  ReadStrategies
	DriverID                               string
	VLAN, Bridge, Power, Wireless, Service Symbol
	// BridgeVLAN identifies the reverse FDB-to-VLAN mapping, where applicable.
	BridgeVLAN Symbol
	// PowerExtension augments or provides a fallback for the standard PSE table.
	PowerExtension Symbol
	// Neighbors preserves default protocol order. Explicit selection is independent.
	Neighbors []NeighborProtocol
	// Access line tables are queried only by their corresponding methods.
	ADSL, DOCSISHeadend, CableModem bool
}

// Capabilities returns an independent summary without probing the device.
func (c *Client) Capabilities() Capabilities {
	s := c.strategyByID(c.Profile().Driver)
	return Capabilities{
		Reads:    s.describe(c.ReadProfile),
		DriverID: s.id, VLAN: s.switching.vlans.source, Bridge: s.switching.forwarding.source,
		BridgeVLAN: s.switching.bridgeVLAN, Power: s.power.source, PowerExtension: s.power.extension,
		Wireless: s.wireless.radio.channel, Service: s.services.source, Neighbors: slices.Clone(s.Neighbors),
		ADSL: s.ADSL, DOCSISHeadend: s.DOCSISHeadend, CableModem: s.CableModem,
	}
}

const (
	qBridgeFDB        Symbol = "Q-BRIDGE-MIB::dot1qTpFdbPort"
	huaweiFDB         Symbol = "HUAWEI-L2MAM-MIB::hwDynFdbPort"
	huaweiPortIndex   Symbol = "HUAWEI-L2IF-MIB::hwL2IfPortIfIndex"
	juniperVLANTag    Symbol = "JUNIPER-L2ALD-MIB::jnxL2aldVlanTag"
	juniperDatabaseID Symbol = "JUNIPER-L2ALD-MIB::jnxL2aldVlanFdbId"
)

// A table binds a source and its interpretation together. Method expressions
// are unbound, so the same strategy can safely serve a borrowed context.
type table[T any] struct {
	source Symbol
	read   func(*Client, context.Context) (Sample[[]T], error)
}

type networkStrategy struct {
	routing                         string
	portIdentity                    Symbol
	id                              string
	switching                       switchingDriver
	power                           powerDriver
	wireless                        wirelessDriver
	services                        table[ServiceBinding]
	neighbor                        neighbors.Profile
	Neighbors                       []NeighborProtocol
	ADSL, DOCSISHeadend, CableModem bool
}

func (c *Client) strategy(ctx context.Context) *networkStrategy {
	return c.strategyByID(c.active(ctx).Driver)
}

func (c *Client) strategyByID(id string) *networkStrategy {
	if c.policy != nil && c.policy.id == id {
		return c.policy
	}
	return strategyFor(id, c.ReadProfile, c.Directory)
}

// Each domain is constructed from the same immutable platform selection.
// A scoped view shares implementations, never the parent's reader.
func strategyFor(id string, rules profile.View, dir schema.Catalog) *networkStrategy {
	topology := rules.Provider("topology", id)
	s := &networkStrategy{
		routing:      rules.Provider("routing", id),
		portIdentity: portIdentitySource(rules.Provider("ports", id)),
		id:           id,
		switching:    switchingFor(rules.Provider("switching", id)),
		power:        powerFor(rules.Provider("power", id)),
		wireless:     wirelessFor(rules.Provider("wireless", id), dir),
		services:     servicesFor(rules.Provider("services", id)),
		neighbor:     neighbors.ForDriver(topology),
		Neighbors:    neighbors.DefaultProtocols(topology),
	}
	s.accessLines(rules.Provider("access", id))
	return s
}

type switchingDriver struct {
	switching.Profile
	platform     string
	vlans        table[VLAN]
	forwarding   table[ForwardingEntry]
	bridgeVLAN   Symbol
	zeroTimeMark bool
}

func switchingFor(id string) switchingDriver {
	s := switchingDriver{
		platform:   id,
		Profile:    switching.For(id),
		vlans:      table[VLAN]{dot1qVLANFdbID, (*Client).standardVLANs},
		forwarding: table[ForwardingEntry]{qBridgeFDB, (*Client).standardForwarding},
		bridgeVLAN: dot1qVLANFdbID,
	}
	switch id {
	case "layer3.arubacx":
		s.vlans = table[VLAN]{ieeeDatabase, (*Client).componentVLANs}
	case "layer2.tplink":
		s.vlans = table[VLAN]{dot1qVLANDescription, (*Client).tpLinkVLANs}
	case "layer3.h3c":
		s.vlans = table[VLAN]{hh3cdot1qVLANName, (*Client).h3cVLANs}
		s.bridgeVLAN = ""
	case "layer3.dell":
		s.bridgeVLAN = ""
	case "layer3.huawei":
		s.forwarding = table[ForwardingEntry]{huaweiFDB, (*Client).combinedForwarding}
	case "layer3.juniper":
		s.bridgeVLAN = juniperVLANTag
	case "layer3.enterasys":
		s.zeroTimeMark = true
	case "layer2.cisco", "layer3.cisco", "layer3.ciscoswitch", "layer3.nexus", "layer3.c3550", "layer3.c4000", "layer3.c6500":
		s.vlans = table[VLAN]{vtpVLANName, (*Client).ciscoVLANs}
	}
	return s
}

type powerDriver struct {
	id                string
	source, extension Symbol
}

func powerFor(id string) powerDriver {
	s := powerDriver{id: id, source: pethPsePortDetectionStatus}
	switch id {
	case "layer2.tplink":
		s.source = tpStatus
	case "layer3.foundry":
		s.source = foundryPowerPort
	case "layer3.aruba":
		s.source = arubaPowerState
	case "layer3.alcatellucent":
		s.extension = aluDetection
	case "layer3.mikrotik", "layer2.mikrotikswos":
		s.extension = mtStatus
	case "layer3.huawei":
		s.source = hwPoePortPowerStatus
	case "layer2.cisco", "layer3.cisco", "layer3.ciscoswitch", "layer3.nexus", "layer3.c3550", "layer3.c4000", "layer3.c6500":
		s.extension = cpeExtPsePortPwrConsumption
	}
	return s
}

func servicesFor(id string) table[ServiceBinding] {
	switch id {
	case "layer2.baystack", "layer3.passport", "layer3.voss", "rapidcity":
		return table[ServiceBinding]{isidVLAN, (*Client).isidBindings}
	case "layer3.nexus":
		return table[ServiceBinding]{cnvoVNetVLAN, (*Client).nexusBindings}
	default:
		return table[ServiceBinding]{}
	}
}

// The two technologies are independent capabilities. Unknown drivers have neither.
func (s *networkStrategy) accessLines(id string) {
	switch id {
	case "layer2.adtran", "layer2.baystack", "layer2.hp", "layer2.hp4000",
		"layer3", "layer3.aironet", "layer3.alcatellucent", "layer3.alteonad",
		"layer3.altiga", "layer3.arista", "layer3.aruba", "layer3.arubacx",
		"layer3.arubainstant", "layer3.bayrs", "layer3.bluecoatsg", "layer3.c1300",
		"layer3.c3550", "layer3.c4000", "layer3.c6500", "layer3.cambium",
		"layer3.checkpoint", "layer3.ciena", "layer3.cisco", "layer3.ciscoasa",
		"layer3.ciscofwsm", "layer3.ciscoswitch", "layer3.contivity", "layer3.cumulus",
		"layer3.dell", "layer3.dlink", "layer3.edgeswitch", "layer3.enterasys",
		"layer3.erx", "layer3.extreme", "layer3.extremewing", "layer3.f5",
		"layer3.f5os", "layer3.force10", "layer3.fortinet", "layer3.foundry",
		"layer3.genua", "layer3.h3c", "layer3.hp9300", "layer3.huawei",
		"layer3.ibmgbtor", "layer3.juniper", "layer3.lancom", "layer3.lantronix",
		"layer3.lenovo", "layer3.maipu", "layer3.meraki", "layer3.microsoft",
		"layer3.mikrotik", "layer3.n1600", "layer3.netonix", "layer3.netscreen",
		"layer3.netsnmp", "layer3.nexus", "layer3.oneaccess", "layer3.onyx",
		"layer3.packetfront", "layer3.paloalto", "layer3.passport", "layer3.pf",
		"layer3.pica8", "layer3.redlion", "layer3.ruckuscontroller", "layer3.scalance",
		"layer3.siemens", "layer3.silverpeak", "layer3.sonic", "layer3.sonicwall",
		"layer3.sophos", "layer3.steelfusion", "layer3.steelhead", "layer3.steelheadex",
		"layer3.sun", "layer3.tachyon", "layer3.tasman", "layer3.teltonika",
		"layer3.teltonikarutos", "layer3.timetra", "layer3.vmware", "layer3.voss",
		"layer3.vyos", "layer3.whiterabbit":
		s.ADSL, s.DOCSISHeadend = true, true
	case "adslline":
		s.ADSL = true
	case "docsiscm", "docsishe", "layer1.bayhub", "layer1.s3000",
		"layer2", "layer2.3com", "layer2.aerohive", "layer2.aironet",
		"layer2.allied", "layer2.atmedia", "layer2.c1900", "layer2.c2900",
		"layer2.catalyst", "layer2.cisco", "layer2.ciscosb", "layer2.exinda",
		"layer2.fortiap", "layer2.hirschmann", "layer2.hpvc", "layer2.kentrox",
		"layer2.ligowave", "layer2.microsens", "layer2.n2270", "layer2.nap222x",
		"layer2.netgear", "layer2.nexans", "layer2.nwss2300", "layer2.orinoco",
		"layer2.ruckusap", "layer2.sixnet", "layer2.tplink", "layer2.trapeze",
		"layer2.ubiquiti", "layer2.zyxel_dslam":
		s.DOCSISHeadend = true
	}
	s.CableModem = id == "docsiscm"
}

// Private strategy columns are resolved solely against the compiled MIBs.
// User extensions cannot replace a profile's on-wire definition.
func (c *Client) strategyColumn(ctx context.Context, sym Symbol) (Sample[map[Index]Field[Value]], error) {
	dir := c.Directory
	if o, ok := dir.Lookup(sym); !ok || !o.Column || !schema.Readable(o) {
		return Sample[map[Index]Field[Value]]{Completion: Unsupported}, ErrUnsupported
	}
	return query.ReadColumn(ctx, c.reader, dir, query.Column[Value]{Symbol: sym, Decode: copyCell})
}
