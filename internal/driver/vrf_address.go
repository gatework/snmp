package driver

import (
	"context"
	"net/netip"
	"slices"

	"github.com/gatework/snmp/internal/capability"
)

// VRFAddresses reads unicast and anycast addresses of one instance. The
// caller must already be in the context selected by VRFSnapshot.
func (c *Client) VRFAddresses(ctx context.Context, name string, excluded map[string][]IfIndex) (Sample[[]IPAddress], error) {
	ctx = c.operation(ctx)
	v := c.vrfRead(ctx)
	v.excluded = excluded
	data, _, err := v.addresses(ctx, name)
	return vrfResult(v, data, err)
}

func (v *vrfRead) addresses(ctx context.Context, name string) ([]IPAddress, vrfPorts, error) {
	owners, err := v.ownership(ctx, name)
	if err != nil {
		return nil, nil, err
	}
	if !v.whole() {
		return nil, nil, ErrIncomplete
	}
	rows := v.inetAddresses(ctx)
	if v.voss || v.id == "layer3.h3c" {
		rows = append(rows, v.vendorAddresses(ctx, name)...)
	}
	if !v.addressCoverage() && v.whole() {
		return nil, nil, ErrUnsupported
	}
	ports := owners
	if v.contextual && !v.routePorts {
		ports = make(vrfPorts)
	}
	kept := rows[:0]
	for _, row := range rows {
		port := row.Interface.Value
		if row.Interface.State != Present || row.Address.IsUnspecified() {
			continue
		}
		switch {
		case !v.contextual:
			if !owners.Owns(port, name) {
				continue
			}
		case v.routePorts:
			if owners[port] != name {
				continue
			}
		default:
			if owner, ok := owners[port]; ok && owner != name {
				continue
			}
			ports[port] = name
		}
		kept = append(kept, row)
	}
	return kept, ports, nil
}

func (v *vrfRead) addressCoverage() bool {
	for _, s := range []Symbol{ipAddressIfIndex, ipAdEntIfIndex, vrfRCAddress, vrfH3CMask, vrfIPv6Prefix} {
		if v.columns[s].Completion == Complete {
			return true
		}
	}
	return false
}

func (v *vrfRead) inetAddresses(ctx context.Context) []IPAddress {
	v.loadVRF(ctx, ipAddressIfIndex, ipAdEntIfIndex)
	if len(v.columns[ipAddressIfIndex].Data) > 0 {
		v.loadVRF(ctx, ipAddressType, ipAddressPrefix)
	}
	if len(v.columns[ipAdEntIfIndex].Data) > 0 {
		v.loadVRF(ctx, ipAdEntNetMask)
	}
	modern := v.decodeAddresses(v.client.scope, ipAddressIfIndex)
	modern = slices.DeleteFunc(modern, func(row IPAddress) bool {
		if row.Type.State != Present {
			v.issues = append(v.issues, ErrIncomplete)
			return true
		}
		return row.Type.Value != 1 && row.Type.Value != 2
	})
	return append(modern, v.decodeAddresses(v.client.scope, ipAdEntIfIndex)...)
}

func (v *vrfRead) vendorAddresses(ctx context.Context, name string) []IPAddress {
	sym := vrfH3CMask
	if v.voss {
		sym = vrfRCAddress
		v.loadVRF(ctx, vrfRCMask, vrfRCIPID, vrfRCName)
	}
	v.loadVRF(ctx, sym, vrfIPv6Prefix)
	var rows []IPAddress
	for _, s := range []Symbol{sym, vrfIPv6Prefix} {
		for _, k := range SortedIndices(v.columns[s].Data) {
			row, ok := v.vendorAddress(s, k, name)
			if !ok {
				continue
			}
			rows = append(rows, row)
		}
	}
	return rows
}

func (v *vrfRead) vendorAddress(s Symbol, k Index, name string) (IPAddress, bool) {
	a, ok := capability.Arcs(string(k))
	if !ok || len(a) < 2 || !portNumber(a[0]) {
		v.invalid(s, k)
		return IPAddress{}, false
	}
	row := IPAddress{Scope: v.client.scope, Key: k, Source: s, Interface: Field[IfIndex]{State: Present, Value: IfIndex(a[0])}}
	switch s {
	case vrfIPv6Prefix:
		row.Address, ok = neighborIP(a[1:], false)
		bits := v.number(s, k)
		if ok && bits.State == Present && bits.Value <= 128 {
			row.Prefix = Field[netip.Prefix]{State: Present, Value: netip.PrefixFrom(row.Address, int(bits.Value)).Masked()}
		} else {
			ok = false
		}
	case vrfRCAddress:
		id := v.number(vrfRCIPID, k)
		if id.State != Present || v.vossOwner(numberKey(id.Value)) != name {
			return IPAddress{}, false
		}
		ip := cell(v.projection, s, k, IP)
		row.Address, ok = ip.Value, ip.State == Present && ip.Value.Is4()
		if ok {
			row.Prefix = v.maskPrefix(vrfRCMask, k, row.Address)
		}
	case vrfH3CMask:
		if a[1] != 1 {
			return IPAddress{}, false
		}
		row.Address, _, ok = capability.Address(a[1:])
		if ok {
			row.Prefix = v.maskPrefix(s, k, row.Address)
		}
	}
	if !ok {
		v.invalid(s, k)
		return IPAddress{}, false
	}
	row.AddressType = 1
	if row.Address.Is6() {
		row.AddressType = 2
	}
	return row, true
}
