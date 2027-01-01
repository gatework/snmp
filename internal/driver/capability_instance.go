package driver

import (
	"context"
	"maps"
	"slices"

	"github.com/gatework/snmp/internal/capability"
	"github.com/gatework/snmp/internal/routing"
)

// Instance describes a VRF advertised by the current management context.
// Name is the raw instance name, including the empty default name. RD and
// route targets are opaque octet strings to support both binary and text.
type Instance = routing.Instance

// Instances lists VRFs and their memberships. It never opens another session.
func (c *Client) Instances(ctx context.Context) (Sample[[]Instance], error) {
	ctx = c.operation(ctx)
	v := c.vrfRead(ctx)
	return v.instances(ctx)
}

func (v *vrfRead) instances(ctx context.Context) (Sample[[]Instance], error) {
	const op = mplsL3VpnVRFOperStatus
	v.loadVRF(ctx, op, mplsL3VpnVRFDescription, mplsL3VpnVRFRD)
	t := v.projection
	for _, sym := range []Symbol{op, mplsL3VpnVRFDescription, mplsL3VpnVRFRD} {
		if len(t.columns[sym].Data) > 0 {
			t.primary = sym
			break
		}
	}
	byName := make(map[string]*Instance)
	ports := make(map[IfIndex]*Instance)
	t.mplsInstances(v.client.scope, byName)
	if len(byName) == 0 && v.whole() {
		switch v.id {
		case "layer3.nexus":
			v.loadVRF(ctx, cContextMappingVRFName)
			t.nexusInstances(v.client.scope, byName)
		case "layer3.arista":
			v.aristaInstances(ctx, byName, ports)
		case "layer3.voss", "rapidcityvrf":
			v.vossInstances(ctx, byName, ports)
		default:
			if v.cisco() {
				v.loadVRF(ctx, cvVRFName, cvVRFInterfaceRowStatus)
				t.ciscoInstances(v.client.scope, byName, ports)
			}
		}
	}
	if v.id == "layer3.juniper" {
		v.juniperInstances(ctx, byName)
	}
	if len(byName) == 0 && v.whole() {
		// A device can return membership rows despite omitting its list.
		// Do not silently treat those ports as belonging to default.
		v.loadVRF(ctx, mplsL3VpnIfConfRowStatus)
		v.instancePorts(byName, ports)
	}
	if len(byName) != 0 {
		if byName[""] == nil && byName["default"] == nil {
			byName["default"] = &Instance{Scope: v.client.scope, Name: "default", Default: true, Source: t.primary}
		}
		v.loadVRF(ctx, mplsL3VpnVRFRT, mplsL3VpnIfConfRowStatus)
		v.routeTargets(byName)
		v.instancePorts(byName, ports)
	}
	return t.sortedInstances(byName)
}

func (t *projection) mplsInstances(scope string, byName map[string]*Instance) {
	for _, sym := range []Symbol{mplsL3VpnVRFOperStatus, mplsL3VpnVRFDescription, mplsL3VpnVRFRD} {
		for _, k := range SortedIndices(t.columns[sym].Data) {
			name, _, ok := instanceKey(k, 0)
			if !ok {
				t.invalid(sym, k)
				continue
			}
			if _, seen := byName[name]; seen {
				continue
			}
			byName[name] = &Instance{
				Scope: scope, Name: name, Default: name == "" || name == "default", Source: t.primary,
				Description: t.text(mplsL3VpnVRFDescription, k),
				OperStatus:  t.number(mplsL3VpnVRFOperStatus, k), RD: t.octets(mplsL3VpnVRFRD, k),
			}
		}
	}
}

func instanceKey(k Index, tail int) (string, []uint32, bool) {
	arcs, ok := capability.Arcs(string(k))
	if !ok {
		return "", nil, false
	}
	return capability.Instance(arcs, tail)
}

func (v *vrfRead) routeTargets(byName map[string]*Instance) {
	const sym = mplsL3VpnVRFRT
	for _, k := range SortedIndices(v.columns[sym].Data) {
		name, suffix, ok := instanceKey(k, 2)
		if ok && v.id == "layer3.juniper" && internalJunosName(name) {
			continue
		}
		instance := byName[name]
		if instance == nil && name == "" {
			instance = byName["default"]
		}
		if !ok || instance == nil || suffix[1] < 1 || suffix[1] > 3 {
			v.invalid(sym, k)
			continue
		}
		value := v.octets(sym, k)
		if value.State != Present || len(value.Value) == 0 {
			continue
		}
		if suffix[1] != 2 {
			instance.ImportTargets = append(instance.ImportTargets, value.Value)
		}
		if suffix[1] != 1 {
			instance.ExportTargets = append(instance.ExportTargets, slices.Clone(value.Value))
		}
	}
}

func (v *vrfRead) instancePorts(byName map[string]*Instance, ports map[IfIndex]*Instance) {
	const sym = mplsL3VpnIfConfRowStatus
	// Precedence applies per interface. A standard row on another port
	// does not promote all vendor observations for that VRF.
	claimed := make(vrfClaims)
	defaultVRF := &Instance{Default: true}
	for _, k := range SortedIndices(v.columns[sym].Data) {
		name, suffix, ok := instanceKey(k, 1)
		if !ok || !portNumber(suffix[0]) {
			v.invalid(sym, k)
			continue
		}
		if v.number(sym, k).Value != 1 {
			continue
		}
		instance := byName[name]
		if name == "" || name == "default" {
			instance = defaultVRF
		} else if v.id == "layer3.juniper" && internalJunosName(name) {
			continue
		}
		if !claimed.add(IfIndex(suffix[0]), instance) {
			v.invalid(sym, k)
		}
	}
	claimed.apply(ports, sym)
	for port, instance := range ports {
		instance.Interfaces = append(instance.Interfaces, port)
	}
}

// Keep every active claim from one table, including the default VRF.
// A nil entry reserves an ambiguous port so later rows cannot reclaim it.
type vrfClaims map[IfIndex]*Instance

func (m vrfClaims) add(port IfIndex, target *Instance) bool {
	if prior, exists := m[port]; exists && prior != target {
		target = nil
	}
	m[port] = target
	return target != nil
}

func (m vrfClaims) apply(ports map[IfIndex]*Instance, sym Symbol) {
	for port, target := range m {
		if target == nil || target.Default {
			delete(ports, port)
			continue
		}
		target.MemberSource = sym
		ports[port] = target
	}
}

func (t *projection) ciscoInstances(scope string, byName map[string]*Instance, ports map[IfIndex]*Instance) {
	names := make(map[uint32]string)
	ids := make(map[string]uint32)
	for _, k := range SortedIndices(t.columns[cvVRFName].Data) {
		id, err := indexParts(k, 1)
		if err != nil || id[0] == 0 || id[0] > 65535 {
			t.invalid(cvVRFName, k)
			continue
		}
		name := t.text(cvVRFName, k)
		if name.State != Present {
			continue
		}
		if name.Value == "" {
			name.Value = "default"
		}
		if prior, exists := ids[name.Value]; exists {
			t.invalid(cvVRFName, k)
			delete(names, prior)
			continue
		}
		ids[name.Value] = id[0]
		names[id[0]] = name.Value
		byName[name.Value] = &Instance{Scope: scope, Name: name.Value, Default: name.Value == "default", Source: cvVRFName}
	}
	const sym = cvVRFInterfaceRowStatus
	claimed := make(vrfClaims)
	for _, k := range SortedIndices(t.columns[sym].Data) {
		id, err := indexParts(k, 2)
		if err != nil || id[0] == 0 || id[0] > 65535 || !portNumber(id[1]) {
			t.invalid(sym, k)
			continue
		}
		if t.number(sym, k).Value != 1 {
			continue
		}
		if !claimed.add(IfIndex(id[1]), byName[names[id[0]]]) {
			t.invalid(sym, k)
		}
	}
	claimed.apply(ports, sym)
}

func (t *projection) nexusInstances(scope string, byName map[string]*Instance) {
	for _, k := range t.keys() {
		arcs, ok := capability.Arcs(string(k))
		if !ok || arcs[0] != uint32(len(arcs)-1) {
			t.invalid(t.primary, k)
			continue
		}
		contextName, valid := capability.Bytes(arcs[1:])
		if !valid {
			t.invalid(t.primary, k)
			continue
		}
		name := t.octets(t.primary, k)
		if name.State != Present {
			continue
		}
		label := string(name.Value)
		if label == "" || label == "default" {
			// VLAN and MST contexts carry an empty VRF value. Their
			// existence confirms the global table, not a VRF mapping.
			byName["default"] = &Instance{Scope: scope, Name: "default", Default: true, Source: t.primary}
			continue
		}
		if byName[label] == nil {
			byName[label] = &Instance{Scope: scope, Name: label, Default: label == "default", Source: t.primary}
		}
		if len(contextName) > 0 {
			byName[label].ContextNames = append(byName[label].ContextNames, string(contextName))
		}
	}
}

func (t *projection) sortedInstances(byName map[string]*Instance) (Sample[[]Instance], error) {
	var rows []Instance
	for _, name := range slices.Sorted(maps.Keys(byName)) {
		v := byName[name]
		slices.Sort(v.ContextNames)
		slices.Sort(v.Interfaces)
		v.Interfaces = slices.Compact(v.Interfaces)
		v.ImportTargets = sortedTargets(v.ImportTargets)
		v.ExportTargets = sortedTargets(v.ExportTargets)
		rows = append(rows, *v)
	}
	return t.finish(rows)
}

func sortedTargets(targets [][]byte) [][]byte {
	slices.SortFunc(targets, slices.Compare[[]byte])
	return slices.CompactFunc(targets, slices.Equal[[]byte])
}
