package driver

import (
	"context"
	"regexp"
	"strings"

	"github.com/gatework/snmp/internal/capability"
)

// The VACM and Nexus keys are length-prefixed octet strings. The
// length-less FRR variant is valid only for the MPLS instance table.
func vrfOctetKey(k Index) (string, bool) {
	arcs, ok := capability.Arcs(string(k))
	if !ok || arcs[0] != uint32(len(arcs)-1) {
		return "", false
	}
	b, ok := capability.Bytes(arcs[1:])
	return string(b), ok
}

func (v *vrfRead) scopeOf(ctx context.Context, name string) (string, bool) {
	if owner := v.client.boundVRF; owner != "" {
		return v.client.scope, name == owner
	}
	if name == "default" {
		return "", true
	}
	if !v.contextual {
		return "", false
	}
	if v.id != "layer3.nexus" && !v.voss {
		return name, true
	}
	if v.contexts == nil {
		v.contexts = make(map[string]string)
		v.reserved = make(map[string]bool)
		if v.voss {
			v.vossMappings(ctx)
		} else {
			v.nexusMappings(ctx)
		}
	}
	if scope, ok := v.contexts[name]; ok {
		return scope, scope != ""
	}
	if v.voss || v.reserved[name] {
		return "", false
	}
	return name, true
}

func (v *vrfRead) nexusMappings(ctx context.Context) {
	const sym = cContextMappingVRFName
	v.loadVRF(ctx, sym)
	if v.columns[sym].Completion == Unsupported {
		// A missing mapping table cannot establish the absence of aliases.
		v.issues = append(v.issues, ErrUnsupported)
		return
	}
	for _, k := range SortedIndices(v.columns[sym].Data) {
		scope, ok := vrfOctetKey(k)
		if !ok {
			v.invalid(sym, k)
			continue
		}
		if scope == "" {
			continue
		}
		// Even a VLAN/MST mapping reserves the context's name.
		v.reserved[scope] = true
		name := v.text(sym, k)
		if name.State != Present || name.Value == "" || name.Value == "default" {
			continue
		}
		prior := v.contexts[name.Value]
		if scope == name.Value || prior == "" || prior != name.Value && scope < prior {
			v.contexts[name.Value] = scope
		}
	}
}

func (v *vrfRead) aristaInstances(ctx context.Context, byName map[string]*Instance, ports map[IfIndex]*Instance) {
	v.loadVRF(ctx, vrfAristaRD, vrfAristaState, vrfAristaIf)
	for _, sym := range []Symbol{vrfAristaRD, vrfAristaState} {
		for _, k := range SortedIndices(v.columns[sym].Data) {
			name, ok := vrfOctetKey(k)
			if !ok {
				v.invalid(sym, k)
				continue
			}
			if name == "" || name == "default" || byName[name] != nil {
				continue
			}
			rd := v.octets(vrfAristaRD, k)
			if string(rd.Value) == "INVALID" {
				rd = Field[[]byte]{State: Absent}
			}
			byName[name] = &Instance{Scope: v.client.scope, Name: name, Source: sym, RD: rd, ContextNames: []string{name}}
		}
	}
	if len(byName) > 0 || v.columns[vrfAristaRD].Completion == Complete && v.columns[vrfAristaState].Completion == Complete {
		byName["default"] = &Instance{Scope: v.client.scope, Name: "default", Default: true, Source: vrfAristaState}
	}
	for _, k := range SortedIndices(v.columns[vrfAristaIf].Data) {
		port, err := ParseIfIndex(k)
		if err != nil {
			v.invalid(vrfAristaIf, k)
			continue
		}
		name := v.text(vrfAristaIf, k)
		if target := byName[name.Value]; target != nil && !target.Default {
			ports[port] = target
			target.MemberSource = vrfAristaIf
		}
	}
}

var vstpContext = regexp.MustCompile(`^[^:]+::[0-9]+$`)

func internalJunosName(name string) bool {
	return name == "" || name == "default" || name == "default-switch" || strings.HasPrefix(name, ":") ||
		strings.HasPrefix(name, "__") && strings.HasSuffix(name, "__")
}

func (v *vrfRead) juniperInstances(ctx context.Context, byName map[string]*Instance) {
	v.loadVRF(ctx, vrfVacmName, vrfJnxVpn)
	served := len(byName) > 0 || len(v.columns[vrfVacmName].Data) > 0
	for name := range byName {
		if internalJunosName(name) {
			delete(byName, name)
		}
	}
	types := make(map[string]uint32)
	for _, k := range SortedIndices(v.columns[vrfJnxVpn].Data) {
		raw, tail, ok := strings.Cut(string(k), ".")
		t, err := indexParts(Index(raw), 1)
		name, valid := vrfOctetKey(Index(tail))
		if !ok || err != nil || !valid {
			v.invalid(vrfJnxVpn, k)
			continue
		}
		types[name] = t[0]
	}
	for _, k := range SortedIndices(v.columns[vrfVacmName].Data) {
		name, ok := vrfOctetKey(k)
		if !ok {
			v.invalid(vrfVacmName, k)
			continue
		}
		if internalJunosName(name) || vstpContext.MatchString(name) || byName[name] != nil {
			continue
		}
		kind := "virtual-router"
		if typ, ok := types[name]; ok {
			if typ != 2 {
				continue
			}
			kind = "vrf"
		}
		byName[name] = &Instance{Scope: v.client.scope, Name: name, Kind: kind, Source: vrfVacmName, ContextNames: []string{name}}
	}
	if served {
		byName["default"] = &Instance{Scope: v.client.scope, Name: "default", Default: true, Source: v.primary}
	}
}

func (v *vrfRead) vossMappings(ctx context.Context) {
	v.loadVRF(ctx, vrfRCName, vrfRCContext)
	if v.columns[vrfRCName].Completion == Unsupported || v.columns[vrfRCContext].Completion == Unsupported {
		v.issues = append(v.issues, ErrUnsupported)
		return
	}
	for _, k := range SortedIndices(v.columns[vrfRCName].Data) {
		name := v.text(vrfRCName, k)
		scope := v.text(vrfRCContext, k)
		if k == "0" || name.State != Present || name.Value == "" {
			continue
		}
		// The numeric key selects the v2c naming rule. Duplicate names or
		// shared v3 contexts make at least one of those selections ambiguous.
		if _, duplicate := v.contexts[name.Value]; duplicate || v.reserved[scope.Value] {
			v.invalid(vrfRCContext, k)
			continue
		}
		if scope.Value != "" {
			v.reserved[scope.Value] = true
		}
		v.contexts[name.Value] = scope.Value
	}
}

func (v *vrfRead) vossOwner(k Index) string {
	if k == "0" {
		return "default"
	}
	return v.text(vrfRCName, k).Value
}

func (v *vrfRead) vossPorts(ctx context.Context) map[IfIndex]string {
	v.loadVRF(ctx, vrfRCName, vrfRCIPID, vrfRCVLANID, vrfRCVLANIf)
	out := make(map[IfIndex]string)
	for _, sym := range []Symbol{vrfRCIPID, vrfRCVLANID} {
		for _, k := range SortedIndices(v.columns[sym].Data) {
			id := v.number(sym, k)
			if id.State != Present {
				continue
			}
			name := v.vossOwner(numberKey(id.Value))
			if name == "" {
				continue
			}
			var port IfIndex
			if sym == vrfRCIPID {
				first, _, ok := strings.Cut(string(k), ".")
				var err error
				port, err = ParseIfIndex(Index(first))
				if !ok || err != nil {
					v.invalid(sym, k)
					continue
				}
			} else {
				p := v.port(vrfRCVLANIf, k)
				if p.State != Present {
					continue
				}
				port = p.Value
			}
			if previous, found := out[port]; found && previous != name {
				v.invalid(sym, k)
				continue
			}
			out[port] = name
		}
	}
	return out
}

func (v *vrfRead) vossInstances(ctx context.Context, byName map[string]*Instance, ports map[IfIndex]*Instance) {
	v.loadVRF(ctx, vrfRCName, vrfRCContext, vrfRCISID)
	for _, k := range SortedIndices(v.columns[vrfRCName].Data) {
		id, err := indexParts(k, 1)
		if err != nil {
			v.invalid(vrfRCName, k)
			continue
		}
		name := v.vossOwner(k)
		if name == "" {
			continue
		}
		row := &Instance{Name: name, Scope: v.client.scope, Default: name == "default", Source: vrfRCName,
			VRFID: Field[uint32]{State: Present, Value: id[0]}}
		if isid := v.number(vrfRCISID, k); isid.Value != 0 {
			row.L3ISID = isid
		}
		if scope := v.text(vrfRCContext, k); scope.Value != "" && !row.Default {
			row.ContextNames = []string{scope.Value}
		}
		byName[name] = row
	}
	for port, name := range v.vossPorts(ctx) {
		if row := byName[name]; row != nil && !row.Default {
			row.MemberSource = vrfRCVLANID
			ports[port] = row
		}
	}
}
