package snmp

import (
	"context"
	"errors"
	"iter"
	"slices"
	"time"
)

// PortQuery opts into independent walks. Its zero value reads interfaces only.
type PortQuery struct {
	State, Media, Stack                  bool
	Groups, VLANs, Neighbors, Forwarding bool
}

// PortSnapshot indexes one observation. Rows and nested slices are read-only.
// The zero value is empty. Looking up a port never contacts the device.
type PortSnapshot struct {
	observed     time.Time
	ports        []Port
	byID         map[IfIndex]int
	byKey        map[string][]PortMatch
	ignored      map[IfIndex]bool
	ignoreStatus Completion
	primary      Completion
	states       Sample[map[IfIndex]PortState]
	media        relations[Media]
	stack        relations[StackLink]
	groups       relations[LinkGroup]
	vlans        relations[Membership]
	neighbors    relations[Neighbor]
	forwarding   relations[ForwardingEntry]
}

// All iterates the ports in interface order.
func (s *PortSnapshot) All() iter.Seq[Port] { return slices.Values(s.ports) }

// Len returns the number of observed interfaces.
func (s *PortSnapshot) Len() int { return len(s.ports) }

// Lookup returns the interface with the supplied ifIndex, if observed.
func (s *PortSnapshot) Lookup(id IfIndex) (Port, bool) {
	n, ok := s.byID[id]
	if !ok {
		return Port{}, false
	}
	return s.ports[n], true
}

// Observation joins only resolved interfaces. Unrequested relations remain
// Unverified. Stack includes links where the port is either endpoint.
// Neighbors inferred solely from a numeric port match are excluded.
func (s *PortSnapshot) Observation(id IfIndex) (PortObservation, bool) {
	port, ok := s.Lookup(id)
	if !ok {
		return PortObservation{}, false
	}
	state := s.states.Data[id]
	state.PhysicalAddress.Value = slices.Clone(state.PhysicalAddress.Value)
	groups := s.groups.get(id)
	for i := range groups.Data {
		groups.Data[i].Members = slices.Clone(groups.Data[i].Members)
	}
	peers := s.neighbors.get(id)
	for i := range peers.Data {
		peers.Data[i] = peers.Data[i].Clone()
	}
	return PortObservation{
		Port:        port,
		State:       Sample[PortState]{Data: state, Completion: s.states.Completion, ObservedAt: s.states.ObservedAt},
		Media:       s.media.get(id),
		Stack:       s.stack.get(id),
		Groups:      groups,
		Memberships: s.vlans.get(id),
		Neighbors:   peers,
		Forwarding:  s.forwarding.get(id),
	}, true
}

// Keep each table once. A group with many members is indexed by row position.
type relations[T any] struct {
	rows      Sample[[]T]
	positions map[IfIndex][]int
	attempted bool
}

func (r *relations[T]) get(id IfIndex) Sample[[]T] {
	out := r.rows
	ids := r.positions[id]
	if len(ids) == 0 {
		out.Data = nil
		return out
	}
	out.Data = make([]T, len(ids))
	for i, j := range ids {
		out.Data[i] = r.rows.Data[j]
	}
	return out
}

func (r *relations[T]) add(id IfIndex, row int) {
	if id == 0 {
		return
	}
	ids := r.positions[id]
	if len(ids) == 0 || ids[len(ids)-1] != row {
		r.positions[id] = append(ids, row)
	}
}

func (r *relations[T]) resolved(field Field[IfIndex], row int) {
	if field.State == Present {
		r.add(field.Value, row)
	}
}

func (r *relations[T]) index(ctx context.Context, read func(context.Context) (Sample[[]T], error), add func(T, int)) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	r.attempted = true
	rows, err := read(ctx)
	r.rows = rows
	if len(rows.Data) > 0 {
		r.positions = make(map[IfIndex][]int)
		for i, row := range rows.Data {
			add(row, i)
		}
	}
	if err == nil && rows.Completion != Complete {
		return ErrIncomplete
	}
	return err
}

// Snapshot collects each selected table once and keeps independent coverage.
// A partial relation leaves the other relations and interface rows available.
func (p Ports) Snapshot(ctx context.Context, q PortQuery) (Sample[PortSnapshot], error) {
	ctx = p.d.engine.Observation(ctx)
	rows, err := p.List(ctx)
	out := Sample[PortSnapshot]{Completion: rows.Completion, ObservedAt: rows.ObservedAt}

	s := &out.Data
	s.ports = rows.Data
	s.observed = rows.ObservedAt
	s.primary = rows.Completion
	ignored, ignoreErr := p.d.engine.IgnoredFor(ctx, rows)
	s.ignoreStatus = ignored.Completion
	if ignoreErr != nil {
		out.Completion = Partial
		err = errors.Join(err, ignoreErr)
	}
	s.ignored = make(map[IfIndex]bool, len(ignored.Data))
	for _, id := range ignored.Data {
		s.ignored[id] = true
	}
	s.byKey = make(map[string][]PortMatch)
	s.byID = make(map[IfIndex]int, len(s.ports))
	for i, port := range s.ports {
		s.byID[port.Index] = i
		s.addKey(port.Index, "IF-MIB::ifName", port.Name)
		s.addKey(port.Index, "IF-MIB::ifDescr", port.Description)
		s.addKey(port.Index, "IF-MIB::ifAlias", port.Alias)
	}
	if issue := s.join(ctx, p, q); issue != nil {
		out.Completion = Partial
		err = errors.Join(ErrIncomplete, err, issue)
	}
	return out, err
}

// PortMatch retains all exact source fields matching a raw port key.
type PortMatch struct {
	Interface IfIndex
	Sources   []Symbol
}

// LookupKey matches the unmodified name, description or alias. Only a single
// match with complete coverage identifies an unambiguous port.
func (s *PortSnapshot) LookupKey(key string) Sample[[]PortMatch] {
	matches := slices.Clone(s.byKey[key])
	for i := range matches {
		matches[i].Sources = slices.Clone(matches[i].Sources)
	}
	return Sample[[]PortMatch]{Data: matches, Completion: s.primary, ObservedAt: s.observed}
}

// Ignored returns the profile exclusion without discarding the original row.
func (s *PortSnapshot) Ignored(id IfIndex) Field[bool] {
	if _, ok := s.byID[id]; !ok || s.ignoreStatus != Complete {
		return Field[bool]{}
	}
	return Field[bool]{State: Present, Value: s.ignored[id]}
}

// Neighbors returns every requested neighbor, including unassigned observations.
func (s *PortSnapshot) Neighbors() Sample[[]Neighbor] {
	out := s.neighbors.rows
	out.Data = slices.Clone(out.Data)
	for i := range out.Data {
		out.Data[i] = out.Data[i].Clone()
	}
	return out
}

func (s *PortSnapshot) readStates(ctx context.Context, p Ports) error {
	rows, err := p.d.engine.StatesFor(ctx, s.ports, s.observed)
	if rows.Completion == Complete && s.primary != Complete {
		rows.Completion = s.primary
	}
	s.states = Sample[map[IfIndex]PortState]{Data: make(map[IfIndex]PortState, len(rows.Data)), Completion: rows.Completion, ObservedAt: rows.ObservedAt}
	for _, row := range rows.Data {
		s.states.Data[row.Index] = row
	}
	if err == nil && rows.Completion != Complete {
		return ErrIncomplete
	}
	return err
}

func (s *PortSnapshot) join(ctx context.Context, p Ports, q PortQuery) error {
	var issues []error
	sw := p.d.Switching()
	if q.State {
		issues = append(issues, s.readStates(ctx, p))
	}
	if q.Media {
		issues = append(issues, s.media.index(ctx, p.Media, func(m Media, i int) { s.media.add(m.Key.Interface, i) }))
	}
	if q.Stack {
		issues = append(issues, s.stack.index(ctx, p.Stack, func(link StackLink, i int) {
			s.stack.add(link.Higher, i)
			s.stack.add(link.Lower, i)
		}))
	}
	if q.Groups {
		issues = append(issues, s.groups.index(ctx, sw.LinkGroups, func(g LinkGroup, i int) {
			s.groups.add(g.Interface, i)
			for _, id := range g.Members {
				s.groups.add(id, i)
			}
		}))
	}
	if q.VLANs {
		issues = append(issues, s.vlans.index(ctx, sw.Memberships, func(row Membership, i int) { s.vlans.resolved(row.Interface, i) }))
	}
	if q.Neighbors {
		read := func(ctx context.Context) (Sample[[]Neighbor], error) { return p.d.Topology().Neighbors(ctx) }
		issues = append(issues, s.neighbors.index(ctx, read, func(row Neighbor, i int) {
			if !row.Inferred {
				s.neighbors.resolved(row.Interface, i)
			}
		}))
	}
	if q.Forwarding {
		issues = append(issues, s.forwarding.index(ctx, sw.Forwarding, func(row ForwardingEntry, i int) { s.forwarding.resolved(row.Interface, i) }))
	}
	return errors.Join(issues...)
}

func (s *PortSnapshot) addKey(id IfIndex, sym Symbol, f Field[string]) {
	if f.State != Present || f.Value == "" {
		return
	}
	matches := s.byKey[f.Value]
	if n := len(matches); n != 0 && matches[n-1].Interface == id {
		matches[n-1].Sources = append(matches[n-1].Sources, sym)
		return
	}
	s.byKey[f.Value] = append(matches, PortMatch{Interface: id, Sources: []Symbol{sym}})
}
