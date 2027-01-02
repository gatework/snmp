package driver

import "strings"

// SONiC can stamp the management table independently of the chassis table.
// Only add an alias for one unambiguous remote and one management time.
// Exact keys are never removed, even if another time was also seen.
func (t *projection) matchManagementTimes(rows []Neighbor, byKey map[Index]int, source Symbol) {
	type pair struct{ port, remote uint32 }
	peers := make(map[pair]int, len(rows))
	for i, n := range rows {
		k := pair{n.Remote.Port, n.Remote.Remote}
		if _, ok := peers[k]; ok || n.ChassisID.State != Present {
			peers[k] = -1
		} else {
			peers[k] = i
		}
	}
	times := make(map[pair]Index)
	for key := range t.columns[source].Data {
		subtype := t.number(source, key)
		if subtype.State != Present || subtype.Value < 1 || subtype.Value > 3 {
			return
		}
		parts := strings.SplitN(string(key), ".", 4)
		if len(parts) != 4 {
			return
		}
		remote := Index(strings.Join(parts[:3], "."))
		id, err := ParseRemoteIndex(remote, false)
		if err != nil {
			return
		}
		k := pair{id.Port, id.Remote}
		if prev, ok := times[k]; ok && prev != remote {
			peers[k] = -1
		}
		times[k] = remote
	}
	for k, key := range times {
		if i, ok := peers[k]; ok && i >= 0 {
			byKey[key] = i
		}
	}
}
