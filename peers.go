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
func (r Routing) ISISPeers(ctx context.Context) (Sample[map[Index]netip.Addr], error) {
	return r.d.engine.RoutingPeers(ctx, false)
}

// EIGRPPeers returns Cisco neighbors keyed by VPN, AS and peer handle.
func (r Routing) EIGRPPeers(ctx context.Context) (Sample[map[Index]netip.Addr], error) {
	return r.d.engine.RoutingPeers(ctx, true)
}
