package snmp

import (
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"time"
)

// CollectionReport summarizes the sources read by an authorized collection.
func (s *CollectionSnapshot) CollectionReport() Report {
	return Report{snapshot: s, operation: "device.collect", status: s.status(), seek: pageRows(s.coverage, func(c Coverage) ResultRow {
		v := completionName(c.Completion)
		return ResultRow{Kind: "coverage", Name: c.label(), Summary: v, State: v}
	})}
}

func (r Report) uses(domain string) bool {
	switch r.operation {
	case "device.collect":
		return true
	case "mac.list":
		return domain == "learning"
	case "binding.list":
		return domain == "bindings"
	case "device.inventory":
		switch domain {
		case "inventory", "system", "identity", "interfaces", "entities", "components", "access_points", "radios":
			return true
		}
	case "port.observe", "port.issues":
		switch domain {
		case "ports", "interfaces", "state", "neighbors", "groups", "memberships", "media", "stack", "learning":
			return true
		}
	case "node.locate":
		switch domain {
		case "endpoints", "ports", "interfaces", "state", "neighbors", "groups", "memberships", "learning", "edge", "wireless", "authorization":
			return true
		case "bindings":
			return r.withBindings
		}
	}
	return false
}

// InventoryReport lists identity, components and interface names. Serial
// numbers and administrator-supplied configuration text are excluded.
func (s *CollectionSnapshot) InventoryReport() Report {
	return Report{snapshot: s, operation: "device.inventory", status: s.status("inventory"), rows: func(yield func(ResultRow) bool) {
		a := s.inventory
		if a.system.Completion != Unverified || a.identity.Completion != Unverified {
			if !yield(ResultRow{Kind: "device", Name: a.system.Data.Name.Value, Summary: a.identity.Data.Model.Value}) {
				return
			}
		}
		for _, e := range a.entities.Data {
			if !yield(ResultRow{Kind: "entity", Name: e.Name.Value, Index: Index(strconv.FormatUint(uint64(e.ID), 10)), Summary: e.Model.Value}) {
				return
			}
		}
		for _, c := range a.components.Data {
			if !yield(ResultRow{Kind: "component", Name: c.Name.Value, Source: c.Source, Index: c.Index, Summary: c.Model.Value}) {
				return
			}
		}
		if !s.wirelessAssets(yield) {
			return
		}
		for _, p := range s.ports.ports {
			if !yield(s.portRow(p)) {
				return
			}
		}
	}}
}

// PortReport selects one interface or all interfaces when id is zero. With
// issuesOnly, only observed anomalies and gaps in state coverage are returned.
func (s *CollectionSnapshot) PortReport(id IfIndex, issuesOnly bool) Report {
	op := "port.observe"
	if issuesOnly {
		op = "port.issues"
	}
	return Report{snapshot: s, operation: op, filter: strconv.FormatUint(uint64(id), 10), status: s.status("ports"), rows: func(yield func(ResultRow) bool) {
		for _, p := range s.ports.ports {
			if id != 0 && p.Index != id {
				continue
			}
			row := s.portRow(p)
			if issuesOnly && row.State == "up" {
				continue
			}
			if !yield(row) {
				return
			}
			if issuesOnly {
				continue
			}
			if !s.portRelations(p, yield) {
				return
			}
		}
	}}
}

// LocateMACReport lists an explicit conclusion followed by every candidate.
func (s *CollectionSnapshot) LocateMACReport(m [6]byte) Report {
	return s.locationReport(macText(m), "", []Location{s.endpoints.LookupMAC(m)}, nil)
}

// LocateIPReport separates the IP conclusion from per-MAC alternatives.
func (s *CollectionSnapshot) LocateIPReport(ip netip.Addr) Report {
	loc := s.endpoints.LookupIP(ip)
	return s.locationReport("", ip.String(), loc.Locations, &loc)
}

func (s *CollectionSnapshot) locationReport(mac, ip string, locations []Location, loc *IPLocation) Report {
	domains := []string{"endpoints"}
	if ip != "" {
		domains = append(domains, "bindings")
	}
	status := s.status(domains...)
	if s.status("endpoints") == Unverified || ip != "" && s.bindings.Completion() == Unverified {
		status = Unverified
	}
	return Report{snapshot: s, operation: "node.locate", withBindings: loc != nil, filter: mac + "|" + ip, status: status, rows: func(yield func(ResultRow) bool) {
		if loc != nil {
			if !yield(conclusion(ip, "", loc.Confirmed, loc.Reasons)) {
				return
			}
			for _, b := range loc.Bindings.Data {
				if !yield(bindingResult(b)) {
					return
				}
			}
		}
		for _, l := range locations {
			if !locationRows(l, yield) {
				return
			}
		}
	}}
}

func (s *CollectionSnapshot) portRow(p Port) ResultRow {
	row := ResultRow{Kind: "port", IfIndex: p.Index, Name: p.Name.Value, State: "unknown"}
	if row.Name == "" {
		row.Name = p.Description.Value
	}
	st := s.ports.states.Data[p.Index]
	switch {
	case st.AdminStatus.State == Present && st.AdminStatus.Value == 2:
		row.State = "disabled"
	case st.OperStatus.State != Present:
		row.State = "unknown"
	case st.OperStatus.Value == 1:
		row.State = "up"
	default:
		row.State = "not_up"
	}
	row.Summary = row.State
	return row
}

func (s *CollectionSnapshot) status(domains ...string) Completion {
	status := Unverified
	seen := 0
	for _, c := range s.coverage {
		if len(domains) != 0 && !slices.Contains(domains, c.Domain) {
			continue
		}
		if c.Err != nil && c.Completion != Unsupported {
			return Partial
		}
		if c.Completion == Unsupported && c.Err == nil && len(domains) == 0 {
			continue
		}
		if seen == 0 {
			status = c.Completion
		}
		if c.Completion != status {
			return Partial
		}
		seen++
	}

	return status
}

func conclusion(ip, mac string, id Field[IfIndex], reasons []LocationReason) ResultRow {
	state := "uncertain"
	if id.State == Present {
		state = "confirmed"
	}
	return ResultRow{Kind: "location", MAC: mac, IP: ip, IfIndex: id.Value, State: state, Barriers: slices.Clone(reasons), Summary: state}
}

// ReviewPlan projects a validated plan. Review alone cannot attest to approval
// or the current device state. An empty plan fails closed.
func ReviewPlan(plan Plan, preview bool) (ResultPage, error) {
	if plan.Version() == 0 {
		return ResultPage{}, ErrInvalidChange
	}
	op := "plan.review"
	if preview {
		op = "change.preview"
	}
	page := ResultPage{Version: 1, Operation: op, Device: plan.DeviceID(), Snapshot: plan.Digest(), ObservedAt: time.Time{}, Completion: "complete", Issues: []string{}}
	page.Rows = append(page.Rows, ResultRow{Kind: "plan", Name: plan.DriverID(), Summary: fmt.Sprintf("v%d, %d steps, %d effects", plan.Version(), len(plan.Steps()), len(plan.Effects()))})
	for _, req := range plan.Requests() {
		row := ResultRow{Kind: "intent", IfIndex: req.Interface, Summary: string(req.Action)}
		if req.VLAN != 0 {
			row.VLANs = []VLANIndex{VLANIndex(req.VLAN)}
		}
		page.Rows = append(page.Rows, row)
	}
	return page, nil
}

func (s *CollectionSnapshot) portRelations(p Port, yield func(ResultRow) bool) bool {
	if role, ok := s.endpoints.Role(p.Index); ok && !yield(roleResult(p.Index, role)) {
		return false
	}
	for _, i := range s.ports.neighbors.positions[p.Index] {
		peer := s.ports.neighbors.rows.Data[i]
		if !yield(ResultRow{Kind: "neighbor", IfIndex: p.Index, Name: peer.Name.Value, Index: peer.Key, Source: peer.Source, Summary: string(peer.Protocol)}) {
			return false
		}
	}
	for _, i := range s.learning.port[p.Index] {
		if !yield(forwardingResult(s.learning.rows.Data[i])) {
			return false
		}
	}
	return true
}

func locationRows(l Location, yield func(ResultRow) bool) bool {
	m := macText(l.MAC)
	if !yield(conclusion("", m, l.Confirmed, l.Reasons)) {
		return false
	}
	seen := make(map[IfIndex]bool)
	for _, c := range l.Candidates {
		row := forwardingResult(c.Observation)
		row.Kind = "candidate"
		row.Evidence = slices.Clone(c.Evidence)
		row.Barriers = slices.Clone(c.Barriers)
		if !yield(row) {
			return false
		}
		if id := row.IfIndex; id != 0 && !seen[id] {
			seen[id] = true
			if !yield(roleResult(id, c.Role)) {
				return false
			}
		}
	}
	return clientRows(l, yield)
}

func clientRows(l Location, yield func(ResultRow) bool) bool {
	m := macText(l.MAC)
	for _, peer := range l.Neighbors {
		if !yield(ResultRow{Kind: "neighbor", MAC: m, IfIndex: peer.Interface.Value, Source: peer.Source, Index: peer.Key, Summary: string(peer.Protocol)}) {
			return false
		}
	}
	for _, session := range l.Sessions {
		status := "unknown"
		if session.Status.State == Present {
			status = strconv.FormatUint(uint64(session.Status.Value), 10)
		}
		if !yield(ResultRow{Kind: "session", MAC: m, IfIndex: session.Interface, State: status, Summary: "client authorization"}) {
			return false
		}
	}
	for _, w := range l.Wireless {
		if !yield(ResultRow{Kind: "wireless", MAC: m, Source: w.Source, Index: w.Key, Summary: w.BSSID.Value.String()}) {
			return false
		}
	}
	return true
}

func (s *CollectionSnapshot) wirelessAssets(yield func(ResultRow) bool) bool {
	for _, ap := range s.inventory.aps.Data {
		if !yield(ResultRow{Kind: "access_point", MAC: ap.MAC.String(), Name: ap.Name.Value, Source: ap.Source, Index: ap.Key, Summary: ap.Model.Value}) {
			return false
		}
	}
	for _, r := range s.inventory.radios.Data {
		if !yield(ResultRow{Kind: "radio", IfIndex: r.Interface.Value, Name: r.Name.Value, Source: r.Source, Index: r.Key, Summary: r.Channel.Value}) {
			return false
		}
	}
	return true
}

func roleResult(id IfIndex, role PortRole) ResultRow {
	var state string
	switch role.Edge.State {
	case Present:
		if role.Edge.Value {
			state = "edge"
		} else {
			state = "non_edge"
		}
	case Invalid:
		state = "edge_conflict"
	case Unknown, Absent:
		state = "edge_unknown"
	}
	row := ResultRow{Kind: "role", IfIndex: id, State: state, Summary: state}
	if role.PVID.State == Present {
		row.VLANs = []VLANIndex{role.PVID.Value}
	}
	if role.Aggregated {
		row.Summary += ", aggregate"
	}
	if role.Tagged {
		row.Summary += ", tagged"
	}
	return row
}
