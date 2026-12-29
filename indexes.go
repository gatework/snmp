package snmp

import (
	"iter"
	"net/netip"
	"slices"
)

// LearningSnapshot indexes complete and partial forwarding observations.
type LearningSnapshot struct {
	rows     Sample[[]ForwardingEntry]
	mac      map[[6]byte][]int
	port     map[IfIndex][]int
	database map[FDBID][]int
}

func indexLearning(rows Sample[[]ForwardingEntry]) LearningSnapshot {
	s := LearningSnapshot{rows: rows, mac: make(map[[6]byte][]int), port: make(map[IfIndex][]int), database: make(map[FDBID][]int)}
	for i, r := range rows.Data {
		s.mac[r.Key.MAC] = append(s.mac[r.Key.MAC], i)
		if n := r.Interface; n.State == Present {
			s.port[n.Value] = append(s.port[n.Value], i)
		}
		if id := r.Key.ID; id.State == Present {
			s.database[id.Value] = append(s.database[id.Value], i)
		}
	}
	return s
}

func selectPositions[T any](s Sample[[]T], positions []int) Sample[[]T] {
	rows := make([]T, len(positions))
	for i, p := range positions {
		rows[i] = s.Data[p]
	}
	s.Data = rows
	return s
}

// All iterates by source and numeric row index.
func (s LearningSnapshot) All() iter.Seq[ForwardingEntry] { return slices.Values(s.rows.Data) }

// Completion reports the coverage of the forwarding observations.
func (s LearningSnapshot) Completion() Completion { return s.rows.Completion }

// LookupMAC returns all rows, including non-learned and unmapped entries.
func (s LearningSnapshot) LookupMAC(mac [6]byte) Sample[[]ForwardingEntry] {
	return selectPositions(s.rows, s.mac[mac])
}

// LookupPort selects rows resolved to an interface.
func (s LearningSnapshot) LookupPort(id IfIndex) Sample[[]ForwardingEntry] {
	return selectPositions(s.rows, s.port[id])
}

// Database returns observations from one explicit filtering database.
func (s LearningSnapshot) Database(id FDBID) Sample[[]ForwardingEntry] {
	return selectPositions(s.rows, s.database[id])
}

// BindingSnapshot indexes addresses within one management scope.
type BindingSnapshot struct {
	rows    Sample[[]NeighborBinding]
	sources []BindingSource
	ip      map[netip.Addr][]int
	mac     map[[6]byte][]int
	port    map[IfIndex][]int
}

func indexBindings(rows Sample[[]NeighborBinding]) BindingSnapshot {
	s := BindingSnapshot{rows: rows, ip: make(map[netip.Addr][]int), mac: make(map[[6]byte][]int), port: make(map[IfIndex][]int)}
	for i, r := range rows.Data {
		s.ip[r.Address] = append(s.ip[r.Address], i)
		s.port[r.Interface] = append(s.port[r.Interface], i)
		if f := r.PhysicalAddress; f.State == Present && len(f.Value) == 6 {
			m := [6]byte(f.Value)
			s.mac[m] = append(s.mac[m], i)
		}
	}
	return s
}

// Sources reports the independent coverage of each attempted table.
func (s BindingSnapshot) Sources() iter.Seq[BindingSource] { return slices.Values(s.sources) }

// Completion reports coverage after joining the address families.
func (s BindingSnapshot) Completion() Completion { return s.rows.Completion }

// All iterates over detached observations, including unresolved entries.
func (s BindingSnapshot) All() iter.Seq[NeighborBinding] {
	return func(yield func(NeighborBinding) bool) {
		for _, r := range s.rows.Data {
			r.PhysicalAddress.Value = slices.Clone(r.PhysicalAddress.Value)
			if !yield(r) {
				return
			}
		}
	}
}

// LookupIP returns every observation of an address, preserving numeric zones.
func (s BindingSnapshot) LookupIP(ip netip.Addr) Sample[[]NeighborBinding] { return s.lookup(s.ip[ip]) }

// LookupMAC selects only exact six-octet hardware addresses.
func (s BindingSnapshot) LookupMAC(mac [6]byte) Sample[[]NeighborBinding] {
	return s.lookup(s.mac[mac])
}

// LookupPort selects bindings on a network layer interface.
func (s BindingSnapshot) LookupPort(id IfIndex) Sample[[]NeighborBinding] {
	return s.lookup(s.port[id])
}

func (s BindingSnapshot) lookup(ids []int) Sample[[]NeighborBinding] {
	out := selectPositions(s.rows, ids)
	for i := range out.Data {
		r := &out.Data[i]
		r.PhysicalAddress.Value = slices.Clone(r.PhysicalAddress.Value)
	}
	return out
}
