// Package switching models bridge and switching identities and relationships.
package switching

import (
	"encoding/json"
	"fmt"
	"iter"
	"slices"
	"strconv"

	"github.com/gatework/snmp/internal/model"
)

// FDBID identifies a filtering database, which can be shared by many VLANs.
type FDBID uint32

// VLANIndex is an observed VLAN table index. Local indexes can exceed 4094.
type VLANIndex = model.VLANIndex

// ValidVLANIndex checks Q-BRIDGE and IEEE8021VlanIndex. Device-local
// indexes occupy the full Unsigned32 range above the reserved VID 4095.
func ValidVLANIndex(n uint32) bool { return n != 0 && n != 4095 }

// FDBIndex identifies a forwarding row. Only Q-BRIDGE carries an FDBID.
type FDBIndex struct {
	ID  model.Field[FDBID]
	MAC [6]byte
}

// ParseFDBIndex validates the complete Q-BRIDGE or BRIDGE suffix.
func ParseFDBIndex(idx model.Index, database bool) (FDBIndex, error) {
	var arcs [7]uint32
	n := model.DecodeIndex(arcs[:], idx)
	var key FDBIndex
	if database {
		if n != 7 {
			return key, model.ErrMalformed
		}
		key.ID = model.Field[FDBID]{State: model.Present, Value: FDBID(arcs[0])}
	} else {
		if n != 6 {
			return key, model.ErrMalformed
		}
		key.ID.State = model.Absent
	}
	for i, arc := range arcs[n-6 : n] {
		if arc > 255 {
			return FDBIndex{}, model.ErrMalformed
		}
		key.MAC[i] = byte(arc)
	}
	return key, nil
}

// VLANsByDatabase builds a reverse index from one coherent observation.
// Repeated time marks may agree, but conflicting VLAN owners are invalid.
func VLANsByDatabase(rows map[model.Index]uint32) (map[FDBID][]VLANIndex, error) {
	out := make(map[FDBID][]VLANIndex)
	seen := make(map[VLANIndex]FDBID, len(rows))
	for idx, raw := range rows {
		var arcs [2]uint32
		if model.DecodeIndex(arcs[:], idx) != 2 || !ValidVLANIndex(arcs[1]) {
			return nil, model.ErrMalformed
		}
		vlan, id := VLANIndex(arcs[1]), FDBID(raw)
		if prev, ok := seen[vlan]; ok {
			if prev != id {
				return nil, model.ErrMalformed
			}
			continue
		}
		out[id] = append(out[id], vlan)
		seen[vlan] = id
	}
	for _, ids := range out {
		slices.Sort(ids)
	}
	return out, nil
}

// VLANSet is a sorted, immutable collection of VLAN candidates. Its zero
// value is empty. Copying it does not copy the backing VLAN list.
type VLANSet struct{ ids []VLANIndex }

// NewVLANSet copies the supplied candidates once and removes duplicates.
func NewVLANSet(ids ...VLANIndex) VLANSet {
	ids = slices.Clone(ids)
	slices.Sort(ids)
	return VLANSet{ids: slices.Compact(ids)}
}

// All visits the observed indexes in ascending order.
func (v VLANSet) All() iter.Seq[VLANIndex] { return slices.Values(v.ids) }

// Contains reports whether a VLAN is a candidate in this database.
func (v VLANSet) Contains(id VLANIndex) bool {
	_, ok := slices.BinarySearch(v.ids, id)
	return ok
}

// Len reports the number of candidate VLANs.
func (v VLANSet) Len() int { return len(v.ids) }

// Values returns a copy that the caller can modify.
func (v VLANSet) Values() []VLANIndex { return slices.Clone(v.ids) }

// MarshalJSON preserves the candidate list when a single row is exported.
func (v VLANSet) MarshalJSON() ([]byte, error) {
	if len(v.ids) == 0 {
		return []byte("[]"), nil
	}
	b, err := json.Marshal(v.ids)
	if err != nil {
		return nil, fmt.Errorf("marshal VLAN indexes: %w", err)
	}
	return b, nil
}

// FDBStatus describes how a bridge acquired an entry.
type FDBStatus uint32

// BRIDGE-MIB and Q-BRIDGE-MIB share these FDB status values.
const (
	FDBOther FDBStatus = iota + 1
	FDBInvalid
	FDBLearned
	FDBSelf
	FDBManagement
)

// ForwardingEntry retains the source table and original suffix, including
// vendor-specific VSI and VLAN fields. A shared FDB can have several VLANs.
type ForwardingEntry struct {
	Scope            string // Protocol context in which the bridge was observed.
	Key              FDBIndex
	Source           model.Symbol
	Index            model.Index
	RawPort          model.Field[uint32]           // Value reported by Source, before platform-specific interpretation.
	Port             model.Field[model.BridgePort] // A resolved bridge port, including a valid zero on SONiC.
	Aggregate        model.Field[model.IfIndex]    // Logical MLT ifIndex, independent of its designated member.
	DesignatedMember model.Field[model.IfIndex]    // A verified aggregate member, not a direct attachment.
	Interface        model.Field[model.IfIndex]
	Status           model.Field[FDBStatus]
	VLANs            VLANSet
}

// ResolvePort attaches an interface only with an explicit mapping from
// BRIDGE-MIB. Zero means no learned port, regardless of the FDB status.
func ResolvePort(x *ForwardingEntry, ports model.Sample[map[model.Index]model.Field[uint32]]) error {
	x.Interface = model.Field[model.IfIndex]{}
	if x.RawPort.Value == 0 {
		x.Port.State = model.Absent
		x.Interface.State = model.Absent
		return nil
	}
	x.Port = model.Field[model.BridgePort]{State: model.Present, Value: model.BridgePort(x.RawPort.Value)}
	idx := model.Index(strconv.FormatUint(uint64(x.Port.Value), 10))
	raw := ports.Data[idx]
	if raw.State == model.Present && raw.Value > 0 && raw.Value <= 2147483647 {
		x.Interface = model.Field[model.IfIndex]{Value: model.IfIndex(raw.Value), State: model.Present}
		return nil
	}
	x.Interface.State = raw.State
	if raw.State == model.Present {
		x.Interface.State = model.Invalid
	}
	if raw.State == model.Unknown && ports.Completion == model.Complete {
		x.Interface.State = model.Absent
	}
	return fmt.Errorf("dot1dBasePortIfIndex.%s: %w", idx, model.ErrIncomplete)
}
