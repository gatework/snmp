// Package endpoint evaluates observations from one device, scope and collection.
package endpoint

import (
	"github.com/gatework/snmp/internal/model"
	"github.com/gatework/snmp/internal/neighbors"
	"github.com/gatework/snmp/internal/ports"
	"github.com/gatework/snmp/internal/switching"
)

// Reason explains a positive observation or a barrier to confirmation.
type Reason string

// Evidence codes are stable across SDK and machine projections.
const (
	Learned          Reason = "learned"
	Authorized       Reason = "authorized_client"
	Station          Reason = "lldp_station"
	MissingProof     Reason = "missing_client_evidence"
	NotLearned       Reason = "not_learned"
	UnknownPort      Reason = "unresolved_interface"
	Inactive         Reason = "inactive_interface"
	Ignored          Reason = "ignored_interface"
	Local            Reason = "local_or_non_unicast"
	Aggregate        Reason = "aggregation"
	Trunk            Reason = "tagged_uplink"
	OtherNeighbor    Reason = "competing_neighbor"
	OtherLocation    Reason = "multiple_locations"
	Conflict         Reason = "conflicting_evidence"
	Wireless         Reason = "wireless_association"
	Incomplete       Reason = "incomplete_evidence"
	NoObservation    Reason = "no_observation"
	AmbiguousIP      Reason = "ambiguous_binding"
	UntrustedSource  Reason = "untrusted_source"
	IdentityConflict Reason = "identity_conflict"
)

// Role is independent of the client's identity. Edge is the observed protocol
// state. An absent or unknown flag does not imply an uplink.
type Role struct {
	Edge               model.Field[bool]
	Aggregated, Tagged bool
	PVID               model.Field[model.VLANIndex]
	PVIDInferred       bool // The PVID comes from a unique untagged membership.
}

// Candidate retains its complete forwarding row even on a failed association.
type Candidate struct {
	Observation switching.ForwardingEntry
	Role        Role
	Evidence    []Reason
	Barriers    []Reason
}

// Decision identifies a local attachment, never physical adjacency.
type Decision struct {
	Confirmed  model.Field[model.IfIndex]
	Candidates []Candidate
	Reasons    []Reason
}

// Interface accumulates evidence once per local ifIndex.
type Interface struct {
	Role            Role
	Up, Ignored     bool
	station         model.Field[[6]byte]
	competing       bool
	stationConflict bool
}

// LocalAgent excludes remote LLDPv2 agents from both positive and
// competing local evidence. Their raw observations are still indexed.
func LocalAgent(n neighbors.Neighbor) bool {
	return n.Protocol != neighbors.LLDP || !n.Remote.V2 || n.NearestBridge.State == model.Present && n.NearestBridge.Value
}

// PeerMAC identifies a MAC advertised as the LLDP remote port identifier.
func PeerMAC(n neighbors.Neighbor) ([6]byte, bool) {
	if n.Protocol != neighbors.LLDP || n.PortSubtype.State != model.Present || n.PortSubtype.Value != 3 || n.PortID.State != model.Present || len(n.PortID.Value) != 6 {
		return [6]byte{}, false
	}
	return [6]byte(n.PortID.Value), true
}

// Peer uses only a direct LLDP local index or a verified bridge mapping.
// Bit 7 is stationOnly. Unknown or additional capabilities cannot confirm.
func (p *Interface) Peer(n neighbors.Neighbor) {
	if !LocalAgent(n) {
		return
	}
	mac, ok := PeerMAC(n)
	if !ok || n.Inferred || (!n.Remote.V2 && n.InterfaceSource != "BRIDGE-MIB::dot1dBasePortIfIndex") ||
		n.EnabledCapabilities.State != model.Present || !stationOnly(n.EnabledCapabilities.Value) {
		p.competing = true
		return
	}
	// stationOnly explicitly precludes other capabilities. Some devices
	// omit the supported mask, but an observed mask must agree.
	if n.Capabilities.State == model.Invalid ||
		n.Capabilities.State == model.Present && !stationOnly(n.Capabilities.Value) {
		p.stationConflict = true
		return
	}
	merge(&p.station, model.Field[[6]byte]{State: model.Present, Value: mac})
}

func stationOnly(b []byte) bool {
	if len(b) == 0 || b[0] != 1 {
		return false
	}
	for _, v := range b[1:] {
		if v != 0 {
			return false
		}
	}
	return true
}

func merge[T comparable](dst *model.Field[T], src model.Field[T]) {
	switch {
	case dst.State == model.Invalid || src.State == model.Unknown || src.State == model.Absent:
	case dst.State == model.Present && src.Value != dst.Value:
		*dst = model.Field[T]{State: model.Invalid}
	default:
		*dst = src
	}
}

// Edge retains contradictory operational flags as invalid.
func (p *Interface) Edge(e switching.EdgePort) { merge(&p.Role.Edge, e.Operational) }

// Membership retains explicit tags and conflicting ingress assignments.
func (p *Interface) Membership(m switching.Membership) {
	merge(&p.Role.PVID, m.PVID)
	if m.PVID.State == model.Present || p.Role.PVID.State != model.Present {
		p.Role.PVIDInferred = false
	}
	p.Role.Tagged = p.Role.Tagged || m.Tagged().Value
}

// Evidence references pre-indexed rows from a single observation.
type Evidence struct {
	Ports         map[model.IfIndex]*Interface
	Local         map[[6]byte]bool
	Complete      bool
	SourceBarrier Reason
	Peers         map[[6]byte]model.Field[model.IfIndex]
}

// TrackPeer retains conflicts involving the same client on another or
// unresolved local port, even if the row could not be indexed by interface.
func (e *Evidence) TrackPeer(n neighbors.Neighbor) {
	mac, ok := PeerMAC(n)
	if !ok || !LocalAgent(n) {
		return
	}
	if e.Peers == nil {
		e.Peers = make(map[[6]byte]model.Field[model.IfIndex])
	}
	port := e.Peers[mac]
	if n.Inferred || n.Interface.State != model.Present {
		port.State = model.Invalid
	} else {
		merge(&port, n.Interface)
	}
	e.Peers[mac] = port
}

// Locate retains each row, including invalid and non-learned observations.
// A second location or an inconclusive row prevents a positive conclusion.
func (e *Evidence) Locate(mac [6]byte, rows []switching.ForwardingEntry, sessions []ports.AuthorizationSession, wireless bool) Decision {
	var out Decision
	if e.SourceBarrier != "" {
		out.Reasons = append(out.Reasons, e.SourceBarrier)
	}
	if !e.Complete {
		out.Reasons = append(out.Reasons, Incomplete)
	}
	if mac == [6]byte{} || mac[0]&1 != 0 || e.Local[mac] {
		out.Reasons = append(out.Reasons, Local)
	}
	if wireless {
		out.Reasons = append(out.Reasons, Wireless)
	}
	peer, observed := e.Peers[mac]
	if len(rows) == 0 {
		if observed || len(sessions) != 0 || wireless {
			out.Reasons = append(out.Reasons, NotLearned)
		} else {
			out.Reasons = append(out.Reasons, NoObservation)
		}
	}
	var location model.Field[model.IfIndex]
	viable := true
	for _, row := range rows {
		c := Candidate{Observation: row}
		if row.Status.State != model.Present || row.Status.Value != switching.FDBLearned {
			c.Barriers = append(c.Barriers, NotLearned)
		} else {
			c.Evidence = append(c.Evidence, Learned)
		}
		id := row.Interface
		p := e.Ports[id.Value]
		if row.Aggregate.State == model.Present || row.DesignatedMember.State == model.Present {
			c.Barriers = append(c.Barriers, Aggregate)
		} else if id.State != model.Present || id.Value == 0 || row.Port.State != model.Present || p == nil {
			c.Barriers = append(c.Barriers, UnknownPort)
		} else {
			merge(&location, id)
			p.evaluate(mac, sessions, &c)
		}
		viable = viable && len(c.Barriers) == 0
		out.Candidates = append(out.Candidates, c)
	}
	if observed && (peer.State != model.Present || location.State == model.Present && peer.Value != location.Value) {
		out.Reasons = append(out.Reasons, OtherNeighbor)
	}
	if location.State == model.Invalid {
		out.Reasons = append(out.Reasons, OtherLocation)
	}
	if viable && len(out.Reasons) == 0 {
		out.Confirmed = location
	}
	return out
}

func (p *Interface) evaluate(mac [6]byte, sessions []ports.AuthorizationSession, c *Candidate) {
	c.Role = p.Role
	if !p.Up {
		c.Barriers = append(c.Barriers, Inactive)
	}
	if p.Ignored {
		c.Barriers = append(c.Barriers, Ignored)
	}
	if p.Role.Aggregated {
		c.Barriers = append(c.Barriers, Aggregate)
	}
	if p.Role.Tagged {
		c.Barriers = append(c.Barriers, Trunk)
	}
	if p.competing || p.station.State == model.Invalid || p.station.State == model.Present && p.station.Value != mac {
		c.Barriers = append(c.Barriers, OtherNeighbor)
	}
	authorized, conflict := authorization(c.Observation, mac, sessions, p.Role.PVID)
	if conflict || p.stationConflict || p.Role.PVID.State == model.Invalid || p.Role.Edge.State == model.Invalid {
		c.Barriers = append(c.Barriers, Conflict)
	}
	if authorized {
		c.Evidence = append(c.Evidence, Authorized)
	}
	station := p.station.State == model.Present && p.station.Value == mac
	if station {
		c.Evidence = append(c.Evidence, Station)
	}
	if !station && !authorized {
		c.Barriers = append(c.Barriers, MissingProof)
	}
}

func authorization(row switching.ForwardingEntry, mac [6]byte, sessions []ports.AuthorizationSession, pvid model.Field[model.VLANIndex]) (bool, bool) {
	var authorized bool
	conflict := pvid.State == model.Present && pvid.Value != 0 && row.VLANs.Len() > 0 && !row.VLANs.Contains(pvid.Value)
	for _, s := range sessions {
		if s.ClientMAC.State != model.Present || s.ClientMAC.Value != mac || s.Status.State != model.Present {
			continue
		}
		if s.Status.Value != 6 {
			if s.Status.Value == 5 || s.Status.Value == 7 {
				conflict = true
			}
			continue
		}
		if s.Interface != row.Interface.Value || s.VLAN.State == model.Invalid ||
			s.VLAN.State == model.Present && s.VLAN.Value != 0 && (row.VLANs.Len() > 0 && !row.VLANs.Contains(s.VLAN.Value) || pvid.State == model.Present && pvid.Value != 0 && pvid.Value != s.VLAN.Value) {
			conflict = true
		} else {
			authorized = true
		}
	}
	return authorized, conflict
}
