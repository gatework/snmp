package switching

import (
	"maps"
	"net/netip"
	"slices"

	"github.com/gatework/snmp/internal/model"
)

// LinkGroup represents all members of a group from the same source.
type LinkGroup struct {
	Interface model.IfIndex
	Members   []model.IfIndex
	Source    model.Symbol
}

// Aggregation associates LACP identities and physical members with peer domains.
type Aggregation struct {
	Groups  map[model.IfIndex]*LAG
	Domains map[string]MLAGDomain
}

// LAGPartner holds one LACP system identity. All-zero partners are absent.
type LAGPartner struct {
	System model.Field[[6]byte]
	Key    model.Field[uint16]
}

// LAG identifies a local bundle and the partner reported by each member.
type LAG struct {
	Interface      model.IfIndex
	Members        map[model.IfIndex]LAGPartner
	Actor, Partner LAGPartner
	LACP, PeerLink bool
	MC             *MultiChassis
	Source         model.Symbol
}

// MultiChassis identifies the vendor group's domain and advertised state.
type MultiChassis struct {
	Kind, Group, Domain string
	State               model.Field[uint32]
}

// MLAGDomain describes the peer relationship independently of member links.
// Role and Status preserve the enumeration codes from the named domain MIB.
type MLAGDomain struct {
	Kind         string
	Role, Status model.Field[uint32]
	SystemMAC    model.Field[[6]byte]
	Peer         model.Field[netip.Addr]
	VLAN         model.Field[VLANIndex]
	PeerLink     model.Field[model.IfIndex]
}

// Attachments resolves membership in descending order of authority. A lower
// priority table cannot add to a claimed group or claim an attached member.
type Attachments struct {
	groups  map[model.IfIndex]*LinkGroup
	members map[model.IfIndex]model.IfIndex
}

// Add records a single source. False indicates contradictory rows in the
// same table. A conflicting source cannot overwrite earlier evidence.
func (a *Attachments) Add(src model.Symbol, group, port model.IfIndex) bool {
	if group == 0 || port == 0 {
		return false
	}
	if a.groups == nil {
		a.groups = make(map[model.IfIndex]*LinkGroup)
		a.members = make(map[model.IfIndex]model.IfIndex)
	}
	g := a.groups[group]
	if g != nil && g.Source != src {
		return true
	}
	if prev, ok := a.members[port]; ok {
		if prev == 0 || prev == group || a.groups[prev].Source != src {
			return true
		}
		// Reserve the member, but suppress it in both contradictory groups.
		// A later lower-priority table cannot repair the ambiguity.
		a.members[port] = 0
		return false
	}
	if g == nil {
		g = &LinkGroup{Interface: group, Source: src}
		a.groups[group] = g
	}
	g.Members = append(g.Members, port)
	a.members[port] = group
	return true
}

// Groups returns a deterministic snapshot unaffected by further changes.
func (a *Attachments) Groups() []LinkGroup {
	var out []LinkGroup
	for _, id := range slices.Sorted(maps.Keys(a.groups)) {
		g := *a.groups[id]
		members := make([]model.IfIndex, 0, len(g.Members))
		for _, member := range g.Members {
			if a.members[member] == id {
				members = append(members, member)
			}
		}
		if len(members) == 0 {
			continue
		}
		g.Members = members
		slices.Sort(g.Members)
		out = append(out, g)
	}
	return out
}
