package driver

import (
	"context"
	"net"
	"net/netip"
	"strings"

	"github.com/gatework/snmp/internal/capability"
	"github.com/gatework/snmp/internal/routing"
)

// IPAddress represents one interface address in the client's management
// context. Prefix is the associated network, distinct from the host address.
type IPAddress = routing.IPAddress

// Addresses preserves both IP-MIB address sources. A modern IPv6 row does
// not establish that the agent publishes IPv4 through the same table.
func (c *Client) Addresses(ctx context.Context) (Sample[[]IPAddress], error) {
	ctx = c.operation(ctx)
	var batch networkRows[IPAddress]
	for _, source := range []Symbol{ipAddressIfIndex, ipAdEntIfIndex} {
		if ctx.Err() != nil {
			break
		}
		batch.add(c.readAddresses(ctx, source))
	}
	return batch.finish(ctx)
}

func (c *Client) readAddresses(ctx context.Context, source Symbol) (Sample[[]IPAddress], error) {
	t := project(ctx, c.reader, source)
	legacy := t.primary == ipAdEntIfIndex
	if legacy {
		t.load(ctx, ipAdEntNetMask)
	} else {
		t.load(ctx, ipAddressPrefix, ipAddressType)
	}
	return finishProjection(t, t.decodeAddresses(c.scope, source))
}

func (t *projection) decodeAddresses(scope string, source Symbol) []IPAddress {
	legacy := source == ipAdEntIfIndex
	var rows []IPAddress
	for _, k := range SortedIndices(t.columns[source].Data) {
		address, ok := addressIndex(k, legacy)
		if !ok {
			t.invalid(source, k)
			continue
		}
		row := IPAddress{Scope: scope, Key: k, Source: source, Address: address.Address, AddressType: address.AddressType, Zone: address.Zone, Interface: t.port(source, k)}
		if legacy {
			row.Prefix = t.maskPrefix(ipAdEntNetMask, k, row.Address)
		} else {
			row.Type = t.number(ipAddressType, k)
			row.Prefix = t.addressPrefix(k, row)
		}
		rows = append(rows, row)
	}
	return rows
}

func addressIndex(k Index, legacy bool) (routing.InetAddress, bool) {
	arcs, ok := capability.Arcs(string(k))
	if !ok {
		return routing.InetAddress{}, false
	}
	if legacy {
		arcs = append([]uint32{1, 4}, arcs...)
	}
	addr, zone, ok := capability.Address(arcs)
	if !ok {
		return routing.InetAddress{}, false
	}
	return routing.InetAddress{Address: addr, AddressType: uint8(arcs[0]), Zone: zone}, true
}

func (t *projection) maskPrefix(sym Symbol, k Index, a netip.Addr) Field[netip.Prefix] {
	return cell(t, sym, k, func(v Value) (netip.Prefix, error) {
		mask, err := IP(v)
		if err != nil || !mask.Is4() {
			return netip.Prefix{}, ErrMalformed
		}
		ones, bits := net.IPMask(mask.AsSlice()).Size()
		if bits != 32 {
			return netip.Prefix{}, ErrMalformed
		}
		return netip.PrefixFrom(a, ones).Masked(), nil
	})
}

// ipAddressPrefix is a RowPointer, not a prefix length. Check its target
// table, interface and address family before accepting the referenced prefix.
func (t *projection) addressPrefix(k Index, row IPAddress) Field[netip.Prefix] {
	ptr := cell(t, ipAddressPrefix, k, objectID)
	if ptr.State != Present {
		return Field[netip.Prefix]{State: ptr.State}
	}
	if ptr.Value == "0.0" {
		return Field[netip.Prefix]{State: Absent}
	}
	raw, ok := strings.CutPrefix(string(ptr.Value), "1.3.6.1.2.1.4.32.1.5.")
	arcs, valid := capability.Arcs(raw)
	if ok && valid && len(arcs) >= 4 && row.Interface.State == Present && arcs[0] == uint32(row.Interface.Value) {
		a, zone, valid := capability.Address(arcs[1 : len(arcs)-1])
		bits := arcs[len(arcs)-1]
		if valid && bits <= uint32(a.BitLen()) && zone == row.Zone && arcs[1] == uint32(row.AddressType) {
			p := netip.PrefixFrom(a, int(bits))
			if p == p.Masked() && p.Contains(row.Address) {
				return Field[netip.Prefix]{Value: p, State: Present}
			}
		}
	}
	t.invalid(ipAddressPrefix, k)
	return Field[netip.Prefix]{State: Invalid}
}

// Route retains the whole path index to distinguish equal-cost next hops.
// An interface value of zero is valid for routes with no outgoing interface.
type Route = routing.Route

// Routes reads the current context's CIDR routes or the legacy IPv4 route
// table. It does not change SNMP credentials or management context.
func (c *Client) Routes(ctx context.Context) (Sample[[]Route], error) {
	ctx = c.operation(ctx)
	t := project(ctx, c.reader, inetCidrRouteIfIndex, ipRouteIfIndex)
	legacy := t.primary == ipRouteIfIndex
	if legacy {
		t.load(ctx, ipRouteMask, ipRouteNextHop, ipRouteProto)
	} else {
		t.load(ctx, inetCidrRouteProto)
	}
	var rows []Route
	for _, k := range t.keys() {
		i := t.number(t.primary, k)
		if i.Value > 2147483647 {
			t.invalid(t.primary, k)
			i.State = Invalid
		}
		row := Route{Scope: c.scope, Key: k, Source: t.primary, Interface: Field[IfIndex]{Value: IfIndex(i.Value), State: i.State}}
		if legacy {
			a, ok := addressIndex(k, true)
			if !ok {
				t.invalid(t.primary, k)
				continue
			}
			row.Destination = t.maskPrefix(ipRouteMask, k, a.Address)
			row.Protocol = t.number(ipRouteProto, k)
			row.NextHop = cell(t, ipRouteNextHop, k, IP)
		} else {
			arcs, ok := capability.Arcs(string(k))
			path, valid := capability.Route(arcs)
			if !ok || !valid {
				t.invalid(t.primary, k)
				continue
			}
			row.Destination = Field[netip.Prefix]{Value: path.Destination, State: Present}
			row.Policy = path.Policy
			row.DestinationZone, row.NextHopZone = path.DestinationZone, path.NextHopZone
			row.NextHop.State = Absent
			if path.NextHop.IsValid() {
				row.NextHop = Field[netip.Addr]{Value: path.NextHop, State: Present}
			}
			row.Protocol = t.number(inetCidrRouteProto, k)
		}
		rows = append(rows, row)
	}
	return finishProjection(t, rows)
}
