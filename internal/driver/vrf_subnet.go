package driver

import (
	"context"
	"maps"
	"net/netip"
	"slices"
	"strings"

	"github.com/gatework/snmp/internal/capability"
	"github.com/gatework/snmp/internal/routing"
)

// VRFSubnet merges interface networks and connected routes within a VRF.
// Sources contains "address", "route", or both, in that order.
type VRFSubnet = routing.VRFSubnet

// VRFSubnets returns the networks associated with one VRF. It does not
// include peer host routes or route-only special-purpose address space.
func (c *Client) VRFSubnets(ctx context.Context, name string, excluded map[string][]IfIndex) (Sample[[]VRFSubnet], error) {
	ctx = c.operation(ctx)
	v := c.vrfRead(ctx)
	v.excluded = excluded
	rows, err := v.subnets(ctx, name)
	return vrfResult(v, rows, err)
}

func (v *vrfRead) subnets(ctx context.Context, name string) ([]VRFSubnet, error) {
	addresses, owners, err := v.addresses(ctx, name)
	if err != nil {
		return nil, err
	}
	nets := make(map[netip.Prefix]VRFSubnet)
	add := func(p netip.Prefix, port Field[IfIndex], source string) {
		entry, ok := nets[p]
		switch {
		case !ok:
			entry = VRFSubnet{Scope: v.client.scope, Name: name, Prefix: p, Interface: port}
		case entry.Interface.State == Invalid || port.State == Invalid:
			entry.Interface = Field[IfIndex]{State: Invalid}
		case source == "route" && entry.Sources[0] == "address":
			// A route can use a logical interface distinct from the address
			// owner (e.g. VOSS). Keep both, but prefer the address evidence.
		case entry.Interface.State == Absent:
			entry.Interface = port
		case port.State != Absent && entry.Interface != port:
			// Once ambiguous, another copy of either port cannot break the tie.
			entry.Interface = Field[IfIndex]{State: Unknown}
		}
		if port.State == Present {
			entry.Interfaces = append(entry.Interfaces, port.Value)
		}
		if !slices.Contains(entry.Sources, source) {
			entry.Sources = append(entry.Sources, source)
		}
		nets[p] = entry
	}
	for _, a := range addresses {
		if a.Prefix.State != Present || a.Address.Is6() && a.Address.IsLinkLocalUnicast() {
			continue
		}
		add(a.Prefix.Value, a.Interface, "address")
	}
	if v.connected {
		for _, route := range v.localRoutes(ctx, name, owners) {
			p := route.prefix
			if p.Bits() == p.Addr().BitLen() {
				continue
			}
			if _, found := nets[p]; !found && vrfSpecial(p) {
				continue
			}
			add(p, route.port, "route")
		}
	}
	out := slices.Collect(maps.Values(nets))
	for i := range out {
		slices.Sort(out[i].Interfaces)
		out[i].Interfaces = slices.Compact(out[i].Interfaces)
	}
	slices.SortFunc(out, func(a, b VRFSubnet) int { return a.Prefix.Compare(b.Prefix) })
	return out, nil
}

var vrfReserved = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("224.0.0.0/4"), netip.MustParsePrefix("255.255.255.255/32"),
	netip.MustParsePrefix("::/127"), netip.MustParsePrefix("fe80::/10"), netip.MustParsePrefix("ff00::/8"),
}

func vrfSpecial(p netip.Prefix) bool {
	for _, block := range vrfReserved {
		if p.Bits() >= block.Bits() && block.Contains(p.Addr()) {
			return true
		}
	}
	return false
}

type vrfRoute struct {
	prefix netip.Prefix
	port   Field[IfIndex]
	hop    netip.Addr
}

func (v *vrfRead) localRoutes(ctx context.Context, name string, owners vrfPorts) []vrfRoute {
	proto, iface := vrfMPLSRouteProto, vrfMPLSRouteIf
	if v.contextual {
		proto, iface = inetCidrRouteProto, inetCidrRouteIfIndex
	}
	v.loadVRF(ctx, proto, iface)
	var rows []vrfRoute
	for _, k := range SortedIndices(v.columns[proto].Data) {
		if v.number(proto, k).Value != 2 {
			continue
		}
		arcs, ok := capability.Arcs(string(k))
		if !ok {
			v.invalid(proto, k)
			continue
		}
		if !v.contextual {
			arcs = v.attributedRoute(k, arcs, name)
			if len(arcs) == 0 {
				continue
			}
		}
		row, ok := parseVRFRoute(arcs, v.voss)
		if !ok {
			v.invalid(proto, k)
			continue
		}
		row.port = v.routeInterface(iface, k, name, owners)
		rows = append(rows, row)
	}
	return rows
}

// A context-specific route can identify an interface absent from the address
// table. In a shared table, membership must instead establish the owner.
func (v *vrfRead) routeInterface(sym Symbol, k Index, name string, owners vrfPorts) Field[IfIndex] {
	port := v.number(sym, k)
	if port.State != Present {
		return Field[IfIndex]{State: port.State}
	}
	if port.Value == 0 {
		return Field[IfIndex]{State: Absent}
	}
	id := IfIndex(port.Value)
	_, assigned := owners[id]
	if !portNumber(port.Value) || (!v.contextual || assigned) && !owners.Owns(id, name) {
		v.invalid(sym, k)
		return Field[IfIndex]{State: Invalid}
	}
	return Field[IfIndex]{State: Present, Value: id}
}

func (v *vrfRead) attributedRoute(k Index, a []uint32, name string) []uint32 {
	if a[0] <= 31 {
		n := int(a[0]) + 1
		if n >= len(a) {
			v.invalid(vrfMPLSRouteProto, k)
			return nil
		}
		raw, ok := capability.Bytes(a[1:n])
		if !ok {
			v.invalid(vrfMPLSRouteProto, k)
			return nil
		}
		if string(raw) == name || len(raw) == 0 && name == "default" {
			return a[n:]
		}
		return nil
	}
	// An unprefixed FRR name must match a served table row. With
	// overlapping names choose the longest complete match.
	var found string
	for _, sym := range []Symbol{mplsL3VpnVRFOperStatus, mplsL3VpnVRFDescription, mplsL3VpnVRFRD} {
		for key := range v.columns[sym].Data {
			if !strings.HasPrefix(string(k), string(key)+".") {
				continue
			}
			label, _, ok := instanceKey(key, 0)
			if ok && len(label) > len(found) {
				found = label
			}
		}
	}
	if found != name || len(a) <= len(name) {
		return nil
	}
	return a[len(name):]
}

func parseVRFRoute(a []uint32, voss bool) (vrfRoute, bool) {
	if voss && len(a) > 0 {
		n := map[uint32]int{1: 4, 2: 16}[a[0]]
		if n > 0 && len(a) >= n+4 && a[n+2] == 0 {
			b, ok := capability.Bytes(a[1 : n+1])
			dest, valid := netip.AddrFromSlice(b)
			next, good := neighborIP(a[n+4:], a[n+3] == 1)
			if ok && valid && good && (a[n+3] == 1 || a[n+3] == 2) && a[n+1] <= uint32(dest.BitLen()) {
				return vrfRoute{prefix: netip.PrefixFrom(dest, int(a[n+1])).Masked(), hop: next}, true
			}
		}
	}
	path, ok := capability.Route(a)
	// Only the VOSS-specific encoding above establishes a local address
	// for the interface lookup in contextPorts.
	return vrfRoute{prefix: path.Destination}, ok
}
