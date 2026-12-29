package driver

// The vendor table roots below are from the pinned per-class catalog.
// Explicit selections do not depend on a prior device classification.
const (
	hpFdpCacheDeviceID                Symbol = "HP-SN-SWITCH-GROUP-MIB::snFdpCacheDeviceId"
	hpFdpCacheAddressType             Symbol = "HP-SN-SWITCH-GROUP-MIB::snFdpCacheAddressType"
	hpFdpCacheAddress                 Symbol = "HP-SN-SWITCH-GROUP-MIB::snFdpCacheAddress"
	hpFdpCacheVersion                 Symbol = "HP-SN-SWITCH-GROUP-MIB::snFdpCacheVersion"
	hpFdpCacheDevicePort              Symbol = "HP-SN-SWITCH-GROUP-MIB::snFdpCacheDevicePort"
	hpFdpCachePlatform                Symbol = "HP-SN-SWITCH-GROUP-MIB::snFdpCachePlatform"
	hpFdpCacheCapabilities            Symbol = "HP-SN-SWITCH-GROUP-MIB::snFdpCacheCapabilities"
	lldpRemSysDesc                    Symbol = "LLDP-MIB::lldpRemSysDesc"
	lldpRemPortDesc                   Symbol = "LLDP-MIB::lldpRemPortDesc"
	lldpRemSysCapSupported            Symbol = "LLDP-MIB::lldpRemSysCapSupported"
	lldpV2RemSysDesc                  Symbol = "LLDP-V2-MIB::lldpV2RemSysDesc"
	lldpV2RemPortDesc                 Symbol = "LLDP-V2-MIB::lldpV2RemPortDesc"
	lldpV2RemSysCapSupported          Symbol = "LLDP-V2-MIB::lldpV2RemSysCapSupported"
	cdpCacheCapabilities              Symbol = "CISCO-CDP-MIB::cdpCacheCapabilities"
	cdpCacheVersion                   Symbol = "CISCO-CDP-MIB::cdpCacheVersion"
	aipAMAPIPAddr                     Symbol = "ALCATEL-IND1-INTERSWITCH-PROTOCOL-MIB::aipAMAPIpAddr"
	aipAMAPLocalIfIndex               Symbol = "ALCATEL-IND1-INTERSWITCH-PROTOCOL-MIB::aipAMAPLocalIfindex"
	aipAMAPLocalPort                  Symbol = "ALCATEL-IND1-INTERSWITCH-PROTOCOL-MIB::aipAMAPLocalPort"
	aipAMAPLocalSlot                  Symbol = "ALCATEL-IND1-INTERSWITCH-PROTOCOL-MIB::aipAMAPLocalSlot"
	aipAMAPRemDeviceType              Symbol = "ALCATEL-IND1-INTERSWITCH-PROTOCOL-MIB::aipAMAPRemDeviceType"
	aipAMAPRemHostname                Symbol = "ALCATEL-IND1-INTERSWITCH-PROTOCOL-MIB::aipAMAPRemHostname"
	extremeEDPNeighborVLANIPAddress   Symbol = "EXTREME-EDP-MIB::extremeEdpNeighborVlanIpAddress"
	extremeEdpNeighborSlot            Symbol = "EXTREME-EDP-MIB::extremeEdpNeighborSlot"
	extremeEdpNeighborPort            Symbol = "EXTREME-EDP-MIB::extremeEdpNeighborPort"
	extremeEdpNeighborSoftwareVersion Symbol = "EXTREME-EDP-MIB::extremeEdpNeighborSoftwareVersion"
	extremeEdpNeighborName            Symbol = "EXTREME-EDP-MIB::extremeEdpNeighborName"
	snFdpCacheDeviceID                Symbol = "FOUNDRY-SN-SWITCH-GROUP-MIB::snFdpCacheDeviceId"
	snFdpCacheAddressType             Symbol = "FOUNDRY-SN-SWITCH-GROUP-MIB::snFdpCacheAddressType"
	snFdpCacheAddress                 Symbol = "FOUNDRY-SN-SWITCH-GROUP-MIB::snFdpCacheAddress"
	snFdpCacheVersion                 Symbol = "FOUNDRY-SN-SWITCH-GROUP-MIB::snFdpCacheVersion"
	snFdpCacheDevicePort              Symbol = "FOUNDRY-SN-SWITCH-GROUP-MIB::snFdpCacheDevicePort"
	snFdpCachePlatform                Symbol = "FOUNDRY-SN-SWITCH-GROUP-MIB::snFdpCachePlatform"
	snFdpCacheCapabilities            Symbol = "FOUNDRY-SN-SWITCH-GROUP-MIB::snFdpCacheCapabilities"
	s5EnMsTopNmmChassisType           Symbol = "S5-ETH-MULTISEG-TOPOLOGY-MIB::s5EnMsTopNmmChassisType"
	s5EnMsTopNmmMACAddr               Symbol = "S5-ETH-MULTISEG-TOPOLOGY-MIB::s5EnMsTopNmmMacAddr"
	s5EnMsTopNmmEnhancedChassisType   Symbol = "S5-ETH-MULTISEG-TOPOLOGY-MIB::s5EnMsTopNmmEnhancedChassisType"
	s5EnMsTopNmmEnhancedMACAddr       Symbol = "S5-ETH-MULTISEG-TOPOLOGY-MIB::s5EnMsTopNmmEnhancedMacAddr"
	mtxrNeighborInterfaceID           Symbol = "MIKROTIK-MIB::mtxrNeighborInterfaceID"
	mtxrNeighborIdentity              Symbol = "MIKROTIK-MIB::mtxrNeighborIdentity"
	mtxrNeighborMACAddress            Symbol = "MIKROTIK-MIB::mtxrNeighborMacAddress"
	mtxrNeighborIPAddress             Symbol = "MIKROTIK-MIB::mtxrNeighborIpAddress"
	mtxrNeighborPlatform              Symbol = "MIKROTIK-MIB::mtxrNeighborPlatform"
)

// ALCATEL-IND1-INTERSWITCH-PROTOCOL-MIB::aipAMAPRemDeviceType
// is a direct leaf in AMAP.pm. Its enum is pinned to netdisco-mibs 4.065.
var amapDeviceTypes = map[uint32]string{
	1:   "unknownDevice",
	2:   "omniSwitch7700",
	3:   "omniSwitch7800",
	4:   "omniSwitch9600",
	5:   "omniSwitch9700",
	6:   "omniSwitch9800",
	7:   "omniSwitch9600E",
	8:   "omniSwitch9700E",
	9:   "omniSwitch9800E",
	10:  "omniSwitch8800",
	20:  "omniSwitch6624",
	21:  "omniSwitch6648",
	22:  "omniSwitch6624Fiber",
	23:  "omniSwitch6624Ver2",
	24:  "omniSwitch6648Ver2",
	30:  "omniSwitch6824",
	31:  "omniSwitch6848",
	32:  "omniSwitch6824Fiber",
	34:  "omniSwitch685024",
	35:  "omniSwitch685048",
	36:  "omniSwitch685024Fiber",
	37:  "omniSwitch6850E24",
	38:  "omniSwitch6850E48",
	39:  "omniSwitch6850E24Fiber",
	40:  "omniSwitch5slotXOS",
	41:  "omniSwitch9slotXOS",
	42:  "omniSwitchRouterXOS",
	43:  "omniAccess408",
	44:  "omniAccess512",
	50:  "omniStack2032",
	51:  "omniStack4024",
	52:  "omniStack5024",
	53:  "omniStack6024",
	54:  "omniStack6048",
	55:  "omniStack6124",
	56:  "omniStack6148",
	57:  "omniStack8008",
	60:  "omniAccess210",
	61:  "omniAccess250",
	62:  "omniAccess280",
	70:  "ipPhone",
	71:  "omniPCX4400",
	72:  "omniSwitch685514",
	73:  "omniSwitch6855U10",
	74:  "omniSwitch685524",
	75:  "omniSwitch6855U24",
	76:  "omniSwitch6424",
	77:  "omniSwitch6448",
	78:  "omniSwitch6424Fiber",
	79:  "omniSwitch6855U24X",
	80:  "omniSwitch62508ME",
	81:  "omniSwitch625024ME",
	82:  "omniSwitch625024SMB",
	214: "omniSwitch6200MIXEDSTACK",
	215: "omniSwitch6224",
	216: "omniSwitch6224P",
	217: "omniSwitch6248",
	218: "omniSwitch6248P",
	219: "omniSwitch6224DC",
	220: "omniSwitch6248DC",
	221: "omniSwitch6212",
	222: "omniSwitch6212P",
	223: "omniSwitch6224U",
	227: "omniSwitch6324",
	249: "omniAccess5000",
	250: "omniAccess4324",
	251: "omniAccess4308",
	252: "omniAccess6000",
	253: "omniAccessAP60",
	254: "omniAccessAP61",
	255: "omniAccessAP70",
}
