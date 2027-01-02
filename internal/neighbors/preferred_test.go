package neighbors

import (
	"net/netip"
	"slices"
	"testing"
)

func TestPreferredAddresses(t *testing.T) {
	var n Neighbor
	for _, ip := range []string{"::", "::1", "fe80::1", "2001:db8::f", "2001:db8::1", "0.0.0.0", "127.0.0.1", "169.254.1.2", "192.0.2.10", "192.0.2.2"} {
		n.ManagementAddresses = append(n.ManagementAddresses, netip.MustParseAddr(ip))
	}
	n.ManagementMACs = [][6]byte{{}, {1}, {4}, {2}}
	for range 2 {
		if a, ok := n.PreferredIPv4(); !ok || a.String() != "192.0.2.2" {
			t.Fatal(a, ok)
		}
		if a, ok := n.PreferredIPv6(); !ok || a.String() != "2001:db8::1" {
			t.Fatal(a, ok)
		}
		if a, ok := n.PreferredManagementMAC(); !ok || a != [6]byte{2} {
			t.Fatal(a, ok)
		}
		slices.Reverse(n.ManagementAddresses)
		slices.Reverse(n.ManagementMACs)
	}
	n = Neighbor{ManagementAddresses: []netip.Addr{netip.MustParseAddr("fe80::17")}}
	if a, ok := n.PreferredIPv6(); !ok || a.String() != "fe80::17" {
		t.Fatal(a, ok)
	}
	if _, ok := n.PreferredIPv4(); ok {
		t.Fatal("unexpected IPv4 address")
	}
	if _, ok := n.PreferredManagementMAC(); ok {
		t.Fatal("invented a MAC")
	}
}
