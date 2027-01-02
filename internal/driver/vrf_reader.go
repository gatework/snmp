package driver

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/gatework/snmp/internal/routing"
)

type vrfPorts = routing.Owners

// VRFInterfaces maps assigned ports to their VRF. In contextual mode the
// active session alone supplies the mapping, except on agents that publish
// the membership table in the default context.
func (c *Client) VRFInterfaces(ctx context.Context) (Sample[map[IfIndex]string], error) {
	ctx = c.operation(ctx)
	v := c.vrfRead(ctx)
	ports, err := v.interfaces(ctx)
	return vrfResult(v, map[IfIndex]string(ports), err)
}

func (v *vrfRead) interfaces(ctx context.Context) (vrfPorts, error) {
	v.mode(ctx)
	scope := v.client.scope
	if !v.contextual || scope == "" && (v.id == "layer3.juniper" || v.id == "layer3.arista" || v.voss) {
		rows, err := v.list(ctx, nil)
		if err != nil {
			return nil, err
		}
		return v.membership(rows)
	}
	name := scope
	if v.client.boundVRF != "" {
		name = v.client.boundVRF
	} else if scope == "" {
		name = "default"
	} else if v.voss || v.id == "layer3.nexus" {
		list, err := v.instances(ctx)
		if err != nil {
			return nil, err
		}
		var owner string
		for _, row := range list.Data {
			if s, ok := v.scopeOf(ctx, row.Name); ok && s == scope {
				if owner != "" && owner != row.Name {
					return nil, ErrMalformed
				}
				owner = row.Name
			}
		}
		if owner == "" {
			return nil, ErrMissing
		}
		name = owner
	}
	if v.routePorts {
		return v.contextPorts(ctx, name), nil
	}
	_, ports, err := v.addresses(ctx, name)
	return ports, err
}

// A partial ownership table cannot establish that unlisted ports belong to
// default. Withhold its data, including neighbors, until ownership is known.
func (v *vrfRead) ownership(ctx context.Context, name string) (vrfPorts, error) {
	if len(v.excluded) > 0 && (name != "default" || v.client.scope != "") {
		return nil, ErrUnsupported
	}
	if !vrfNameOK(name) {
		return nil, ErrMalformed
	}
	v.mode(ctx)
	if len(v.excluded) > 0 && v.contextual && v.id != "layer3.juniper" {
		return nil, ErrUnsupported
	}
	if v.contextual {
		scope, ok := v.scopeOf(ctx, name)
		if !v.whole() {
			return nil, ErrIncomplete
		}
		if !ok || scope != v.client.scope {
			return nil, fmt.Errorf("VRF %q unavailable in this context: %w", name, ErrUnsupported)
		}
		if v.routePorts {
			return v.contextPorts(ctx, name), nil
		}
		if name != "default" || v.id != "layer3.juniper" {
			return make(vrfPorts), nil
		}
	}
	rows, err := v.list(ctx, nil)
	if err != nil {
		return nil, err
	}
	if !v.whole() {
		return nil, ErrIncomplete
	}
	if !slices.ContainsFunc(rows, func(i Instance) bool { return i.Name == name }) {
		return nil, ErrMissing
	}
	return v.membership(rows)
}

// An unsupported walk is not evidence of an empty membership table. Require
// the applicable walk or an explicit observation for each non-default VRF.
func (v *vrfRead) membership(rows []Instance) (vrfPorts, error) {
	if !v.whole() {
		return nil, ErrIncomplete
	}
	members, err := routing.Membership(rows, v.excluded)
	if err != nil {
		return nil, err
	}
	for _, row := range rows {
		if row.Default && len(rows) > 1 {
			continue
		}
		if _, ok := v.excluded[row.Name]; !ok && !v.membershipCovered(row) {
			return nil, ErrIncomplete
		}
	}
	return members, nil
}

func (v *vrfRead) membershipCovered(row Instance) bool {
	complete := func(sym Symbol) bool { return v.columns[sym].Completion == Complete }
	if row.MemberSource == mplsL3VpnIfConfRowStatus {
		return complete(mplsL3VpnIfConfRowStatus)
	}
	switch row.Source {
	case cvVRFName:
		return complete(cvVRFInterfaceRowStatus)
	case vrfAristaRD, vrfAristaState:
		return complete(vrfAristaIf)
	case vrfRCName:
		return complete(vrfRCIPID) && complete(vrfRCVLANID) && complete(vrfRCVLANIf)
	case vrfVacmName:
		// A Junos context alone provides no membership information.
		return false
	default:
		return complete(mplsL3VpnIfConfRowStatus)
	}
}

func (v *vrfRead) contextPorts(ctx context.Context, name string) vrfPorts {
	if v.voss {
		return v.vossContextPorts(ctx, name)
	}
	out := make(vrfPorts)
	v.loadVRF(ctx, inetCidrRouteIfIndex, ifName)
	byName := make(map[string]IfIndex)
	for _, k := range SortedIndices(v.columns[ifName].Data) {
		p, err := ParseIfIndex(k)
		if err != nil {
			v.invalid(ifName, k)
			continue
		}
		label := v.text(ifName, k).Value
		if _, ok := byName[label]; ok {
			p = 0
		}
		byName[label] = p
	}
	for _, k := range SortedIndices(v.columns[inetCidrRouteIfIndex].Data) {
		p := v.number(inetCidrRouteIfIndex, k).Value
		if !portNumber(p) {
			continue
		}
		out[IfIndex(p)] = name
		label, _, ok := strings.Cut(v.text(ifName, numberKey(p)).Value, " rtif(")
		if ok && byName[label] != 0 {
			out[byName[label]] = name
		}
	}
	return out
}

func (v *vrfRead) vossContextPorts(ctx context.Context, name string) vrfPorts {
	owners := v.vossPorts(ctx)
	out := make(vrfPorts)
	for port, owner := range owners {
		if owner == name {
			out[port] = name
		}
	}
	v.loadVRF(ctx, ipAdEntIfIndex)
	for _, route := range v.localRoutes(ctx, name, owners) {
		if route.port.State == Present {
			out[route.port.Value] = name
		}
		if !route.hop.Is4() || route.hop.IsUnspecified() {
			continue
		}
		key := Index(route.hop.String())
		port := v.port(ipAdEntIfIndex, key)
		if port.State != Present {
			continue
		}
		if owner, assigned := owners[port.Value]; assigned && owner != name {
			v.invalid(ipAdEntIfIndex, key)
			continue
		}
		out[port.Value] = name
	}
	return out
}
