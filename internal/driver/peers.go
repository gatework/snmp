package driver

import (
	"context"
	"errors"
	"fmt"
	"net/netip"

	"github.com/gatework/snmp/internal/routing"
)

// InetAddress is an RFC 4001 address with an optional numeric zone.
// AddressType preserves the distinction between an absent and a zero zone.
type InetAddress = routing.InetAddress

// ParseInetAddress decodes type.length.address[.zone] in network byte order.
func ParseInetAddress(idx Index) (InetAddress, error) {
	addr, ok := addressIndex(idx, false)
	if !ok {
		return InetAddress{}, ErrMalformed
	}
	return addr, nil
}

type peerTable struct {
	binding string
	family  Symbol
	decode  func([]byte) (netip.Addr, bool)
}

// ISISPeers reads each binary IS-IS adjacency address with its address family.
func (c *Client) ISISPeers(ctx context.Context) (Sample[map[Index]netip.Addr], error) {
	return c.routingPeers(ctx, peerTable{
		binding: "isis_adj", family: "ISIS-MIB::isisISAdjIPAddrType", decode: netip.AddrFromSlice,
	})
}

// EIGRPPeers accepts Cisco's text and binary representations of peer addresses.
func (c *Client) EIGRPPeers(ctx context.Context) (Sample[map[Index]netip.Addr], error) {
	return c.routingPeers(ctx, peerTable{
		binding: "c_eigrp_peers", family: "CISCO-EIGRP-MIB::cEigrpPeerAddrType", decode: eigrpAddress,
	})
}

func eigrpAddress(data []byte) (netip.Addr, bool) {
	if ip, err := netip.ParseAddr(string(data)); err == nil {
		return ip, ip.Zone() == ""
	}
	return netip.AddrFromSlice(data)
}

// Keep only complete pairs from the same adjacency. A truncated walk can
// still supply valid pairs, but it can never establish an empty table.
func (c *Client) routingPeers(ctx context.Context, table peerTable) (Sample[map[Index]netip.Addr], error) {
	ctx = c.Observation(ctx)
	b, ok := c.lookupBinding(c.Provider(ctx, "routing"), table.binding)
	if !ok || !b.Column || !b.Readable() {
		return Sample[map[Index]netip.Addr]{ObservedAt: c.SnapshotTime(), Completion: Unsupported}, ErrUnsupported
	}
	rows, err := c.strategyColumn(ctx, Symbol(b.Symbol))
	out := Sample[map[Index]netip.Addr]{ObservedAt: rows.ObservedAt, Completion: rows.Completion}
	if len(rows.Data) == 0 {
		return out, err
	}
	families, familyErr := c.strategyColumn(ctx, table.family)
	out.Data = make(map[Index]netip.Addr, len(rows.Data))
	var issue error
	for _, k := range SortedIndices(rows.Data) {
		ip, e := table.address(rows.Data[k], families.Data[k])
		if e != nil {
			if issue == nil {
				issue = fmt.Errorf("%s.%s: %w", b.Symbol, k, e)
			}
			continue
		}
		out.Data[k] = ip
	}
	if err != nil || familyErr != nil || issue != nil {
		out.Completion = Partial
		return out, errors.Join(ErrIncomplete, err, familyErr, issue)
	}
	return out, nil
}

func (t peerTable) address(raw, family Field[Value]) (netip.Addr, error) {
	if raw.State == Invalid || family.State == Invalid {
		return netip.Addr{}, ErrMalformed
	}
	if raw.State != Present || family.State != Present {
		return netip.Addr{}, ErrIncomplete
	}
	kind, err := unsigned32(family.Value)
	if err != nil || raw.Value.Kind != Octets {
		return netip.Addr{}, ErrMalformed
	}
	ip, ok := t.decode(raw.Value.Bytes)
	if !ok || !(kind == 1 && ip.Is4() || kind == 2 && ip.Is6()) {
		return netip.Addr{}, ErrMalformed
	}
	return ip, nil
}
