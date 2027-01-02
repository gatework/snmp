package driver

import "context"

// VOSS can present an MLT under its designated physical member. Validate
// ownership by original row first so a shared port cannot merge two groups.
type mltTable struct {
	keys       map[Index]IfIndex
	designated map[IfIndex]Field[IfIndex]
	blocked    map[IfIndex]bool
}

func (r *lagReader) readMLTs(ctx context.Context) *mltTable {
	if r.mlt != nil {
		return r.mlt
	}
	rows := r.col(ctx, rapidIndex)
	m := &mltTable{
		keys:       make(map[Index]IfIndex, len(rows)),
		designated: make(map[IfIndex]Field[IfIndex], len(rows)),
		blocked:    make(map[IfIndex]bool),
	}
	r.mlt = m
	if len(rows) == 0 {
		return m
	}
	r.col(ctx, rapidDP)
	r.col(ctx, rapidPorts)
	complete := r.columns[rapidIndex].Completion == Complete && r.columns[rapidDP].Completion == Complete && r.columns[rapidPorts].Completion == Complete
	owner := make(map[IfIndex]Index)
	conflict := make(map[Index]bool)
	claim := func(sym Symbol, k Index, id IfIndex) {
		if prev, ok := owner[id]; ok && prev != k {
			conflict[prev], conflict[k] = true, true
			r.invalid(sym, k)
		} else {
			owner[id] = k
		}
	}
	for _, k := range SortedIndices(rows) {
		id := r.port(rapidIndex, k)
		if id.State != Present {
			continue
		}
		claim(rapidIndex, k, id.Value)
		m.keys[k] = id.Value
		member := Field[IfIndex]{}
		if complete {
			member.State = Absent
		}
		dp := r.number(rapidDP, k)
		ports := r.cell(rapidPorts, k, PortList)
		if dp.State == Invalid || ports.State == Invalid {
			conflict[k] = true
		}
		for _, p := range ports.Value {
			if p <= 1 {
				continue
			}
			port := IfIndex(p - 1) // bit zero is reserved on VOSS
			claim(rapidPorts, k, port)
			if complete && uint32(port) == dp.Value {
				member = Field[IfIndex]{State: Present, Value: port}
				m.keys[k] = port
			}
		}
		m.designated[id.Value] = member
	}
	for k := range conflict {
		delete(m.keys, k)
		m.designated[r.port(rapidIndex, k).Value] = Field[IfIndex]{State: Invalid}
	}
	for id, k := range owner {
		if conflict[k] {
			m.blocked[id] = true
		}
	}
	return m
}

func (r *lagReader) rapidKeys(ctx context.Context) map[Index]IfIndex {
	return r.readMLTs(ctx).keys
}

func (r *lagReader) rapidMembers(ctx context.Context) {
	keys := r.rapidKeys(ctx)
	for _, idx := range SortedIndices(keys) {
		for _, p := range r.cell(rapidPorts, idx, PortList).Value {
			if p > 1 {
				r.add(rapidPorts, keys[idx], IfIndex(p-1))
			}
		}
	}
}
