package snmp

import (
	"context"
	"net/netip"
	"slices"

	"github.com/gatework/snmp/internal/endpoint"
)

// PortRole describes attachment-independent edge, VLAN and group facts.
type PortRole = endpoint.Role

// LocationCandidate records one observation with supporting and contrary evidence.
type LocationCandidate = endpoint.Candidate

// LocationReason is a stable explanation code.
type LocationReason = endpoint.Reason

// Location evidence and uncertainty codes.
const (
	ReasonLearned          = endpoint.Learned
	ReasonAuthorized       = endpoint.Authorized
	ReasonStation          = endpoint.Station
	ReasonMissingProof     = endpoint.MissingProof
	ReasonNotLearned       = endpoint.NotLearned
	ReasonUnknownPort      = endpoint.UnknownPort
	ReasonInactive         = endpoint.Inactive
	ReasonIgnored          = endpoint.Ignored
	ReasonLocal            = endpoint.Local
	ReasonAggregate        = endpoint.Aggregate
	ReasonTrunk            = endpoint.Trunk
	ReasonOtherNeighbor    = endpoint.OtherNeighbor
	ReasonOtherLocation    = endpoint.OtherLocation
	ReasonConflict         = endpoint.Conflict
	ReasonWireless         = endpoint.Wireless
	ReasonIncomplete       = endpoint.Incomplete
	ReasonNoObservation    = endpoint.NoObservation
	ReasonAmbiguousIP      = endpoint.AmbiguousIP
	ReasonUntrustedSource  = endpoint.UntrustedSource
	ReasonIdentityConflict = endpoint.IdentityConflict
)

// Location retains the matching observations and a separate conclusion.
// Confirmed is Present only when the requested identity is unambiguous.
type Location struct {
	Neighbors  []Neighbor
	MAC        [6]byte
	Confirmed  Field[IfIndex]
	Candidates []LocationCandidate
	Reasons    []LocationReason
	Bindings   []NeighborBinding
	Wireless   []Association
	Sessions   []AuthorizationSession
}

// IPLocation preserves every binding, including non-Ethernet addresses.
// Locations are per-MAC alternatives. Confirmed applies to the address itself.
type IPLocation struct {
	Confirmed Field[IfIndex]
	Reasons   []LocationReason
	Bindings  Sample[[]NeighborBinding]
	Locations []Location
}

// EndpointSnapshot joins learning, address and client evidence in one scope.
type EndpointSnapshot struct {
	peers        map[[6]byte][]Neighbor
	clients      map[IfIndex][][6]byte
	learning     LearningSnapshot
	bindings     BindingSnapshot
	evidence     endpoint.Evidence
	wireless     map[[6]byte][]Association
	sessions     map[[6]byte][]AuthorizationSession
	edges        Sample[[]EdgePort]
	associations Sample[[]Association]
	auth         Sample[[]AuthorizationSession]
}

func (s *CollectionSnapshot) collectEndpoints(ctx context.Context, d *Device, ingress Sample[map[IfIndex]PortPVID]) {
	e := &s.endpoints
	e.learning, e.bindings = s.learning, s.bindings
	e.edges = s.observe(ctx, "edge", true, d.Switching().EdgePorts)
	e.auth = s.observe(ctx, "authorization", true, d.Ports().AuthorizationSessions)
	e.associations = s.observe(ctx, "wireless", true, d.Wireless().Associations)
	s.coverage = append(s.coverage, Coverage{Domain: "ingress", Completion: ingress.Completion, ObservedAt: ingress.ObservedAt})
	stack := s.ports.stack.rows
	if !s.ports.stack.attempted {
		stack = s.observe(ctx, "stack", true, d.Ports().Stack)
	}
	indexEndpoints(e, &s.ports, ingress, stack)
	// An externally chosen mapping may explain a candidate, but cannot
	// independently prove attachment. Preserve all observations for review.
	switch {
	case d.Profile().Rule == "conflict":
		e.evidence.SourceBarrier = endpoint.IdentityConflict
	case !d.engine.TrustedAttachmentSources():
		e.evidence.SourceBarrier = endpoint.UntrustedSource
	}
	status := Complete
	if !e.evidence.Complete {
		status = Partial
	}
	s.coverage = append(s.coverage, Coverage{Domain: "endpoints", Completion: status, ObservedAt: s.observed})
}

func indexEndpoints(e *EndpointSnapshot, s *PortSnapshot, ingress Sample[map[IfIndex]PortPVID], stack Sample[[]StackLink]) {
	e.evidence = endpoint.Evidence{Ports: make(map[IfIndex]*endpoint.Interface, len(s.ports)), Local: make(map[[6]byte]bool),
		Complete: s.primary == Complete && s.states.Completion == Complete && s.groups.rows.Completion == Complete &&
			s.neighbors.rows.Completion == Complete && s.ignoreStatus == Complete && e.learning.rows.Completion == Complete}
	for _, status := range []Completion{e.edges.Completion, e.auth.Completion, e.associations.Completion, s.vlans.rows.Completion, ingress.Completion, stack.Completion} {
		if status != Unsupported && status != Complete {
			e.evidence.Complete = false
		}
	}
	aggregated := s.stackedAggregates(stack.Data)
	for _, p := range s.ports {
		st := s.states.Data[p.Index]
		up := st.OperStatus.State == Present && st.OperStatus.Value == 1 && !(st.AdminStatus.State == Present && st.AdminStatus.Value != 1)
		ev := &endpoint.Interface{Up: up, Ignored: s.ignored[p.Index]}
		ev.Role.Aggregated = len(s.groups.positions[p.Index]) > 0 || aggregated[p.Index]
		port := ingress.Data[p.Index]
		ev.Role.PVID, ev.Role.PVIDInferred = port.PVID, port.Inferred
		for _, i := range s.vlans.positions[p.Index] {
			ev.Membership(s.vlans.rows.Data[i])
		}
		for _, i := range s.neighbors.positions[p.Index] {
			ev.Peer(s.neighbors.rows.Data[i])
		}
		e.evidence.Ports[p.Index] = ev
		if mac := st.PhysicalAddress; mac.State == Present && len(mac.Value) == 6 {
			e.evidence.Local[[6]byte(mac.Value)] = true
		}
	}
	for _, edge := range e.edges.Data {
		if p := e.evidence.Ports[edge.Interface.Value]; edge.Interface.State == Present && p != nil {
			p.Edge(edge)
		}
	}
	indexClients(e, s.neighbors.rows.Data)
}

// Keep the raw client observations independent of eligibility for a
// reverse lookup, which requires a reliable local interface.
func indexClients(e *EndpointSnapshot, peers []Neighbor) {
	e.peers = make(map[[6]byte][]Neighbor)
	e.clients = make(map[IfIndex][][6]byte)
	for _, n := range peers {
		e.evidence.TrackPeer(n)
		if m, ok := endpoint.PeerMAC(n); ok {
			e.peers[m] = append(e.peers[m], n)
			if !n.Inferred && n.Interface.State == Present && n.Interface.Value != 0 && endpoint.LocalAgent(n) {
				e.clients[n.Interface.Value] = append(e.clients[n.Interface.Value], m)
			}
		}
	}
	e.sessions = make(map[[6]byte][]AuthorizationSession)
	for _, a := range e.auth.Data {
		if a.ClientMAC.State == Present {
			m := a.ClientMAC.Value
			e.sessions[m] = append(e.sessions[m], a)
			if a.Interface != 0 {
				e.clients[a.Interface] = append(e.clients[a.Interface], m)
			}
		}
	}
	e.wireless = make(map[[6]byte][]Association)
	for _, a := range e.associations.Data {
		if len(a.Station) == 6 {
			m := [6]byte(a.Station)
			e.wireless[m] = append(e.wireless[m], a)
		}
	}
}

func cloneAssociations(rows []Association) []Association {
	out := slices.Clone(rows)
	for i := range out {
		r := &out[i]
		r.AP.Value = slices.Clone(r.AP.Value)
		r.Station = slices.Clone(r.Station)
		r.BSSID.Value = slices.Clone(r.BSSID.Value)
		r.SSID.Value = slices.Clone(r.SSID.Value)
	}
	return out
}

// Associations returns all wireless observations, including unbound stations.
func (e EndpointSnapshot) Associations() Sample[[]Association] {
	out := e.associations
	out.Data = cloneAssociations(out.Data)
	return out
}

// Sessions returns all authorization sessions, including incomplete ones.
func (e EndpointSnapshot) Sessions() Sample[[]AuthorizationSession] {
	out := e.auth
	out.Data = slices.Clone(out.Data)
	return out
}

// Edges returns observed operational edge states with component identities.
func (e EndpointSnapshot) Edges() Sample[[]EdgePort] {
	out := e.edges
	out.Data = slices.Clone(out.Data)
	return out
}

// Role returns the observed port role independently of any endpoint.
func (e EndpointSnapshot) Role(id IfIndex) (PortRole, bool) {
	if p := e.evidence.Ports[id]; p != nil {
		return p.Role, true
	}
	return PortRole{}, false
}

// LookupMAC retains every candidate, including unresolved forwarding rows.
func (e EndpointSnapshot) LookupMAC(mac [6]byte) Location {
	rows := e.learning.LookupMAC(mac)
	decision := e.evidence.Locate(mac, rows.Data, e.sessions[mac], len(e.wireless[mac]) != 0)
	peers := slices.Clone(e.peers[mac])
	for i := range peers {
		peers[i] = peers[i].Clone()
	}
	return Location{MAC: mac, Neighbors: peers, Confirmed: decision.Confirmed, Candidates: decision.Candidates, Reasons: decision.Reasons,
		Bindings: e.bindings.LookupMAC(mac).Data, Sessions: slices.Clone(e.sessions[mac]), Wireless: cloneAssociations(e.wireless[mac])}
}

// LookupPort locates MACs observed in forwarding rows, authorization sessions
// or LLDP port identifiers mapped to this local interface. Each MAC appears
// once, with its full evidence, even when the forwarding entry has aged out.
func (e EndpointSnapshot) LookupPort(id IfIndex) []Location {
	var out []Location
	seen := make(map[[6]byte]bool)
	add := func(m [6]byte) {
		if !seen[m] {
			out = append(out, e.LookupMAC(m))
			seen[m] = true
		}
	}
	for _, pos := range e.learning.port[id] {
		add(e.learning.rows.Data[pos].Key.MAC)
	}
	for _, mac := range e.clients[id] {
		add(mac)
	}
	return out
}

// LookupIP requires one usable MAC and one zone identity. The binding
// interface may be a routed VLAN and is never used as the attachment port.
func (e EndpointSnapshot) LookupIP(ip netip.Addr) IPLocation {
	out := IPLocation{Bindings: e.bindings.LookupIP(ip)}
	seen := make(map[[6]byte]bool)
	var zone [3]uint32
	ambiguous := false
	for _, b := range out.Bindings.Data {
		if !b.Usable() || len(b.PhysicalAddress.Value) != 6 {
			ambiguous = true
			continue
		}
		z := [3]uint32{uint32(b.AddressType), b.Zone}
		if ip.IsLinkLocalUnicast() {
			z[2] = uint32(b.Interface)
		}
		if len(seen) != 0 && zone != z {
			ambiguous = true
		}
		zone = z
		mac := [6]byte(b.PhysicalAddress.Value)
		if !seen[mac] {
			out.Locations = append(out.Locations, e.LookupMAC(mac))
			seen[mac] = true
		}
	}
	if out.Bindings.Completion != Complete {
		out.Reasons = append(out.Reasons, ReasonIncomplete)
	}
	if len(seen) == 0 {
		out.Reasons = append(out.Reasons, ReasonNoObservation)
	}
	if len(seen) > 1 || ambiguous {
		out.Reasons = append(out.Reasons, ReasonAmbiguousIP)
	}
	if len(out.Reasons) == 0 {
		out.Confirmed = out.Locations[0].Confirmed
		out.Reasons = slices.Clone(out.Locations[0].Reasons)
	} else if e.evidence.SourceBarrier != "" {
		out.Reasons = append(out.Reasons, e.evidence.SourceBarrier)
	}
	return out
}

func (e EndpointSnapshot) hasObservations() bool {
	return len(e.edges.Data) > 0 || len(e.auth.Data) > 0 || len(e.associations.Data) > 0
}
