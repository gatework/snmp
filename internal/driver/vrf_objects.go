package driver

// Each private column is selected by the corresponding discovered driver.
const (
	vrfCiscoMAC       Symbol = "CISCO-IETF-IP-MIB::cInetNetToMediaPhysAddress"
	vrfAristaState    Symbol = "ARISTA-VRF-MIB::aristaVrfState"
	vrfAristaRD       Symbol = "ARISTA-VRF-MIB::aristaVrfRouteDistinguisher"
	vrfAristaIf       Symbol = "ARISTA-VRF-MIB::aristaVrfIfMembership"
	vrfVacmName       Symbol = "SNMP-VIEW-BASED-ACM-MIB::vacmContextName"
	vrfJnxVpn         Symbol = "JUNIPER-VPN-MIB::jnxVpnRowStatus"
	vrfH3CMask        Symbol = "HH3C-IP-ADDRESS-MIB::hh3cIpAddrSetMask"
	vrfIPv6Prefix     Symbol = "IPV6-MIB::ipv6AddrPfxLength"
	vrfIPv6MAC        Symbol = "IPV6-MIB::ipv6NetToMediaPhysAddress"
	vrfMPLSRouteIf    Symbol = "MPLS-L3VPN-STD-MIB::mplsL3VpnVrfRteInetCidrIfIndex"
	vrfMPLSRouteProto Symbol = "MPLS-L3VPN-STD-MIB::mplsL3VpnVrfRteInetCidrProto"
	vrfRCContext      Symbol = "RAPID-CITY::rcVrfContextName"
	vrfRCAddress      Symbol = "RAPID-CITY::rcIpAdEntAddr"
	vrfRCMask         Symbol = "RAPID-CITY::rcIpAdEntNetMask"
	vrfRCIPID         Symbol = "RAPID-CITY::rcIpAdEntVrfId"
	vrfRCISID         Symbol = "RAPID-CITY::rcVrfIpVpnIsidNumber"
	vrfRCName         Symbol = "RAPID-CITY::rcVrfName"
	vrfRCVLANIf       Symbol = "RAPID-CITY::rcVlanIfIndex"
	vrfRCVLANID       Symbol = "RAPID-CITY::rcVlanVrfId"
	vrfOldARPMAC      Symbol = "RFC1213-MIB::atPhysAddress"
)
