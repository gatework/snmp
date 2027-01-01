package snmp

import (
	"context"
	"net/netip"

	"github.com/gatework/snmp/internal/driver"
	"github.com/gatework/snmp/internal/routing"
)

// InetAddress carries the address, InetAddressType and optional zone identifier.
type InetAddress = routing.InetAddress

// ParseInetAddress decodes a complete RFC 4001 type.length.address index.
func ParseInetAddress(idx Index) (InetAddress, error) { return driver.ParseInetAddress(idx) }

// ISISPeers returns IS-IS neighbors keyed by circuit, adjacency and address index.
// Incomplete or mismatched address families leave valid pairs in a partial sample.
func (r Routing) ISISPeers(ctx context.Context) (Sample[map[Index]netip.Addr], error) {
	return r.d.engine.ISISPeers(ctx)
}

// EIGRPPeers returns Cisco neighbors keyed by VPN, AS and peer handle.
// Text and binary addresses must agree with the reported address family.
func (r Routing) EIGRPPeers(ctx context.Context) (Sample[map[Index]netip.Addr], error) {
	return r.d.engine.EIGRPPeers(ctx)
}
