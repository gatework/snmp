package switching

import (
	"math/bits"

	"github.com/gatework/snmp/internal/model"
)

// MSTRegion holds the original octets defining one multiple spanning tree
// region. A device-wide region has an absent component.
type MSTRegion struct {
	Component model.Field[uint32]
	Name      model.Field[[]byte]
	Revision  model.Field[uint32]
	Digest    model.Field[[16]byte]
}

// MSTAssignment relates a VLAN to the spanning tree in its bridge component.
type MSTAssignment struct {
	Component model.Field[uint32]
	VLAN      VLANIndex
	Instance  uint32
	Source    model.Symbol
}

// MSTMap resolves Cisco's two 2048-bit halves. The first bit is VLAN zero,
// so its numbering differs from a BRIDGE-MIB PortList. Reserved IDs are skipped.
type MSTMap struct {
	assignments [4096]model.Field[uint32]
}

// Add records one instance bitmap. A contradictory VLAN is suppressed across
// all rows. The caller can still use the uncontested portion of the sample.
func (m *MSTMap) Add(instance uint32, high bool, bitmap []byte) error {
	if len(bitmap) > 256 {
		return model.ErrMalformed
	}
	base := 0
	if high {
		base = 2048
	}
	var issue error
	for i, b := range bitmap {
		for b != 0 {
			bit := bits.LeadingZeros8(b)
			b &^= 0x80 >> bit
			vid := base + i*8 + bit
			if vid == 0 || vid == 4095 {
				continue
			}
			entry := &m.assignments[vid]
			if entry.State == model.Invalid || entry.State == model.Present && entry.Value != instance {
				entry.State = model.Invalid
				issue = model.ErrMalformed
				continue
			}
			*entry = model.Field[uint32]{State: model.Present, Value: instance}
		}
	}
	return issue
}

// Rows returns an ordered set of unambiguous assignments.
func (m *MSTMap) Rows(low, high model.Symbol) []MSTAssignment {
	var rows []MSTAssignment
	for vid, entry := range m.assignments {
		if entry.State != model.Present {
			continue
		}
		src := low
		if vid >= 2048 {
			src = high
		}
		rows = append(rows, MSTAssignment{Component: model.Field[uint32]{State: model.Absent}, VLAN: VLANIndex(vid), Instance: entry.Value, Source: src})
	}
	return rows
}
