package change

import "maps"

// A rule authorizes exactly one intent. A direct rule has one destination
// and may share a PDU. A resolver performs live joins for a single intent.
type rule struct {
	Resolver string
	Targets  []string
}

type grants map[Operation]rule

func direct(symbol string) rule                       { return rule{Targets: []string{symbol}} }
func resolveWith(name string, targets ...string) rule { return rule{Resolver: name, Targets: targets} }

// Each declaration lists the driver IDs explicitly. A new driver receives
// no implicit writes, and extensions to the read directory have no effect.
func register(dst map[string]grants, ids []string, parts ...grants) {
	combined := make(grants)
	for _, part := range parts {
		for op, r := range part {
			if _, exists := combined[op]; exists {
				panic("duplicate operation grant: " + op)
			}
			combined[op] = r
		}
	}
	for _, id := range ids {
		if _, exists := dst[id]; exists {
			panic("duplicate write policy: " + id)
		}
		dst[id] = combined
	}
}

var (
	system = grants{
		Name: direct(sysName), Location: direct(sysLocation), Contact: direct(sysContact),
		PortAlias: direct(ifAlias), PortAdmin: direct(ifAdminStatus),
	}
	entities = grants{EntityAlias: direct(entPhysicalAlias), AssetID: direct(entPhysicalAssetID)}
	pse      = grants{Power: direct(pethPsePortAdminEnable)}
	bridge   = grants{VLANName: direct(dot1qVLANStaticName)}
	cdp      = grants{CDP: direct(cdpGlobalRun), CDPInterval: direct(cdpGlobalMessageInterval), CDPHoldTime: direct(cdpGlobalHoldTime)}

	trunkMembers = [...]string{vlanTrunkPortVlansEnabled, vlanTrunkPortVlansEnabled2k, vlanTrunkPortVlansEnabled3k, vlanTrunkPortVlansEnabled4k}
	tagged       = resolveWith("vtp", append([]string{vlanTrunkPortSetSerialNo}, trunkMembers[:]...)...)
	vtp          = grants{
		PortVLAN: resolveWith("vtp", vmVLAN), PortPVID: resolveWith("vtp", vlanTrunkPortNativeVLAN),
		NativeVLAN: resolveWith("vtp", vlanTrunkPortNativeVLAN, vmVLAN), TagVLAN: tagged, UntagVLAN: tagged,
	}
	stack = grants{
		PortName:  resolveWith("stack", portName),
		PortSpeed: resolveWith("stack", portAdminSpeed), PortDuplex: resolveWith("stack", portDuplex),
	}
	mau   = resolveWith("mau", ifMauDefaultType, ifMauAutoNegAdminStatus)
	rapid = grants{
		PortName:   direct(rcPortName),
		PortSpeed:  resolveWith("rapid", rcPortAutoNegotiate, rcPortAdminSpeed),
		PortDuplex: resolveWith("rapid", rcPortAutoNegotiate, rcPortAdminDuplex),
		VLANName:   direct(rcVLANName),
		PortVLAN:   resolveWith("rapid", rcVLANPortMembers, rcVLANPortDefaultVLANID),
		PortPVID:   resolveWith("rapid", rcVLANPortDefaultVLANID),
		TagVLAN:    resolveWith("rapid", rcVLANPortMembers),
		UntagVLAN:  resolveWith("rapid", rcVLANPortMembers),
		CreateVLAN: resolveWith("rapid", rcVLANName, rcVLANRowStatus),
		DeleteVLAN: resolveWith("rapid", rcVLANRowStatus),
	}
	extreme = grants{
		PortVLAN:  resolveWith("extreme", ifStackStatus, dot1qPvid, dot1qVLANStaticEgressPorts),
		PortPVID:  resolveWith("extreme", ifStackStatus, dot1qPvid),
		TagVLAN:   resolveWith("extreme", ifStackStatus, dot1qVLANStaticEgressPorts),
		UntagVLAN: resolveWith("extreme", ifStackStatus, dot1qVLANStaticEgressPorts),
	}
)

func ciscoPolicies(dst map[string]grants) {
	register(dst, []string{"layer2.c1900"}, system, entities, pse, bridge, cdp, grants{
		PortDuplex: resolveWith("c1900", swPortFullDuplex),
		PortName:   resolveWith("c1900", swPortName),
	})
	register(dst, []string{"layer2.c2900"}, system, entities, pse, cdp, vtp, grants{
		PortDuplex: resolveWith("c2900", c2900PortDuplexState), PortSpeed: resolveWith("c2900", c2900PortAdminSpeed),
	})
	register(dst, []string{"layer2.catalyst"}, system, entities, pse, cdp, vtp, stack)
	register(dst, []string{"layer3.c3550"}, system, entities, pse, cdp, vtp, grants{
		PortName: stack[PortName], PortSpeed: stack[PortSpeed],
		PortDuplex: resolveWith("stack-auto", portDuplex),
	})
	register(dst, []string{"layer3.c4000"}, system, entities, pse, cdp, vtp, grants{PortDuplex: mau, PortSpeed: mau})
	register(dst, []string{"layer3.c6500"}, system, entities, pse, cdp, vtp, grants{
		PortName:   resolveWith("stack", portName),
		PortSpeed:  resolveWith("c6500", portAdminSpeed, ifMauDefaultType, ifMauAutoNegAdminStatus),
		PortDuplex: resolveWith("c6500", portDuplex, ifMauDefaultType, ifMauAutoNegAdminStatus),
	})
	register(dst, []string{"layer2.cisco", "layer3.cisco", "layer3.ciscoswitch", "layer3.nexus"}, system, entities, pse, cdp, vtp)
	register(dst, []string{"layer3.c9800"}, system, cdp, vtp)
	register(dst, []string{"layer2.airespace"}, system, bridge, cdp)
	register(dst, []string{"layer2.aironet", "layer2.ciscosb", "layer3.enterasys"}, system, entities, pse, bridge, cdp)
}

func vendorPolicies(dst map[string]grants) {
	register(dst, []string{"layer2.baystack", "layer3.passport", "layer3.voss"}, system, entities, pse, rapid)
	// The S3000 partition modes cannot be mapped to a boolean admin state.
	noAdmin := maps.Clone(system)
	delete(noAdmin, PortAdmin)
	register(dst, []string{"layer1.bayhub"}, noAdmin, entities, pse, bridge, grants{PortAdmin: resolveWith("bayhub", s5EnPortPartStatus)})
	register(dst, []string{"layer1.s3000"}, noAdmin, entities, pse, bridge)
	noAlias := maps.Clone(system)
	delete(noAlias, PortAlias)
	register(dst, []string{"layer7.stormshield"}, noAlias)
	register(dst, []string{"layer2.hp"}, system, entities, pse, bridge, cdp, grants{
		PortVLAN: resolveWith("hp", dot1qPvid, dot1qVLANStaticEgressPorts),
		TagVLAN:  resolveWith("hp", dot1qVLANStaticEgressPorts),
	})
	register(dst, []string{"layer2.hp4000"}, system, entities, pse, cdp, grants{
		PortVLAN: resolveWith("hp4000", hpVLANMemberTagged2), TagVLAN: resolveWith("hp4000", hpVLANMemberTagged2),
		VLANName: resolveWith("hp4000", hpVLANIdentName),
	})
	// A PVID alone cannot establish untagged egress on Arista.
	register(dst, []string{"layer3.arista"}, system, entities, pse, bridge)
	register(dst, []string{"layer3.extreme"}, system, entities, pse, bridge, extreme)
	register(dst, []string{"layer3.foundry"}, system, entities, pse, bridge, grants{PortVLAN: resolveWith("foundry", snVLANByPortMemberRowStatus, snVLANByPortMemberTagMode)})
	register(dst, []string{"layer2.tplink"}, system, entities, pse, grants{VLANName: direct(dot1qVLANDescription)})
	register(dst, []string{"layer3.ciena"}, system, entities, pse, grants{VLANName: direct(wwpLeosVLANName)})
	register(dst, []string{"layer3.h3c"}, system, entities, pse, grants{VLANName: direct(hh3cdot1qVLANName)})
	register(dst, []string{"layer3.huawei"}, system, entities, pse, bridge, grants{PortPower: direct(hwPoePortEnable)})
}
