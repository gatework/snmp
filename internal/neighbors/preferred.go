package neighbors

import (
	"bytes"
	"net/netip"
)

// PreferredIPv4 selects a stable management address without changing the
// original observations. A regular unicast address wins over a local one.
func (n Neighbor) PreferredIPv4() (netip.Addr, bool) { return n.preferredIP(true) }

// PreferredIPv6 is the IPv6 counterpart of PreferredIPv4.
func (n Neighbor) PreferredIPv6() (netip.Addr, bool) { return n.preferredIP(false) }

func (n Neighbor) preferredIP(ipv4 bool) (netip.Addr, bool) {
	var best netip.Addr
	for _, addr := range n.ManagementAddresses {
		if !addr.IsValid() || addr.Is4() != ipv4 || addr.IsMulticast() {
			continue
		}
		if !best.IsValid() || addr.IsGlobalUnicast() && !best.IsGlobalUnicast() ||
			addr.IsGlobalUnicast() == best.IsGlobalUnicast() && addr.Less(best) {
			best = addr
		}
	}
	return best, best.IsValid()
}

// PreferredManagementMAC returns the smallest nonzero unicast MAC. A
// placeholder or a multicast address cannot identify an individual node.
func (n Neighbor) PreferredManagementMAC() ([6]byte, bool) {
	var best [6]byte
	for _, mac := range n.ManagementMACs {
		if mac == [6]byte{} || mac[0]&1 != 0 {
			continue
		}
		if best == [6]byte{} || bytes.Compare(mac[:], best[:]) < 0 {
			best = mac
		}
	}
	return best, best != [6]byte{}
}
