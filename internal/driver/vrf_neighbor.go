package driver

import (
	"bytes"
	"context"
	"net/netip"

	"github.com/gatework/snmp/internal/capability"
	"github.com/gatework/snmp/internal/routing"
)

// VRFNeighbors returns usable non-local observations owned by this instance.
// Independent source observations are retained, including conflicts.
func (c *Client) VRFNeighbors(ctx context.Context, name string, excluded map[string][]IfIndex) (Sample[[]NeighborBinding], error) {
	sample, _, err := c.VRFBindingSources(ctx, name, excluded)
	return sample, err
}

// VRFBindingSources establishes ownership before reading bindings. Coverage
// describes the underlying tables before the VRF and self-address filters.
func (c *Client) VRFBindingSources(ctx context.Context, name string, excluded map[string][]IfIndex) (Sample[[]NeighborBinding], []BindingSource, error) {
	ctx = c.operation(ctx)
	v := c.vrfRead(ctx)
	v.excluded = excluded
	rows, sources, err := v.neighbors(ctx, name)
	out, err := vrfResult(v, rows, err)
	return out, sources, err
}

type vrfIP struct {
	port IfIndex
	addr routing.InetAddress
}

func selfIP(port IfIndex, ip netip.Addr, kind uint8, zone uint32) vrfIP {
	if !ip.Is6() || !ip.IsLinkLocalUnicast() {
		port = 0
	}
	return vrfIP{port: port, addr: routing.InetAddress{AddressType: kind, Address: ip, Zone: zone}}
}

func (v *vrfRead) neighbors(ctx context.Context, name string) ([]NeighborBinding, []BindingSource, error) {
	addresses, ports, err := v.addresses(ctx, name)
	if err != nil {
		return nil, nil, err
	}
	v.loadVRF(ctx, ifPhysAddress)
	if !v.whole() {
		return nil, nil, ErrIncomplete
	}
	local := make(map[vrfIP]bool, len(addresses))
	for _, a := range addresses {
		local[selfIP(a.Interface.Value, a.Address, a.AddressType, a.Zone)] = true
	}
	bindings, sources, err := v.client.BindingSources(ctx)
	kept := bindings.Data[:0]
	for _, row := range bindings.Data {
		p := row.Interface
		if v.contextual && ports[p] != name || !v.contextual && !ports.Owns(p, name) {
			continue
		}
		if !row.Usable() || local[selfIP(p, row.Address, row.AddressType, row.Zone)] {
			continue
		}
		own := v.octets(ifPhysAddress, numberKey(uint32(p)))
		if own.State == Invalid || bytes.Equal(row.PhysicalAddress.Value, own.Value) {
			continue
		}
		kept = append(kept, row)
	}
	clear(bindings.Data[len(kept):])
	return kept, sources, err
}

func neighborIP(arcs []uint32, arp bool) (netip.Addr, bool) {
	size := 16
	if arp {
		size = 4
	}
	if len(arcs) == size+1 && arcs[0] == uint32(size) {
		arcs = arcs[1:]
	}
	if len(arcs) != size {
		return netip.Addr{}, false
	}
	b, ok := capability.Bytes(arcs)
	if !ok {
		return netip.Addr{}, false
	}
	return netip.AddrFromSlice(b)
}
