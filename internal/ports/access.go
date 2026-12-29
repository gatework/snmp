package ports

import (
	"maps"
	"net"
	"slices"

	"github.com/gatework/snmp/internal/model"
)

// AuthorizationSession represents an individual authentication session.
// ID is an opaque octet string, stored losslessly in a comparable Go string.
// An observed VLAN of zero denotes a session without an assigned VLAN.
type AuthorizationSession struct {
	Interface model.IfIndex
	ID        string
	ClientMAC model.Field[[6]byte]
	Status    model.Field[uint32]
	VLAN      model.Field[model.VLANIndex]
}

// Authorization holds sorted unique assignments for one interface.
type Authorization struct {
	Interface model.IfIndex
	VLANs     []model.VLANIndex
}

// Session decodes the IF-MIB ifIndex followed by an implied 1..64 octet
// authentication session ID. Preserve the raw bytes, including embedded NUL.
func Session(idx model.Index) (AuthorizationSession, error) {
	var arcs [65]uint32
	n := model.DecodeIndex(arcs[:], idx)
	if n < 2 || arcs[0] == 0 || arcs[0] > 2147483647 {
		return AuthorizationSession{}, model.ErrMalformed
	}
	var raw [64]byte
	for i, arc := range arcs[1:n] {
		if arc > 255 {
			return AuthorizationSession{}, model.ErrMalformed
		}
		raw[i] = byte(arc)
	}
	return AuthorizationSession{Interface: model.IfIndex(arcs[0]), ID: string(raw[:n-1])}, nil
}

// AuthorizedVLANs aggregates only observed nonzero assignments.
func AuthorizedVLANs(rows []AuthorizationSession) []Authorization {
	groups := make(map[model.IfIndex][]model.VLANIndex)
	for _, row := range rows {
		if row.VLAN.State == model.Present && row.VLAN.Value != 0 {
			groups[row.Interface] = append(groups[row.Interface], row.VLAN.Value)
		}
	}
	var result []Authorization
	for _, id := range slices.Sorted(maps.Keys(groups)) {
		values := groups[id]
		slices.Sort(values)
		result = append(result, Authorization{Interface: id, VLANs: slices.Compact(values)})
	}
	return result
}

// PortSecurity is a row of CISCO-PORT-SECURITY-MIB::cpsIfConfigTable.
// LastMAC is the most recently seen address. A violation is not implied.
type PortSecurity struct {
	Interface                                     model.IfIndex
	Enabled, Sticky                               model.Field[bool]
	Status, ViolationAction                       model.Field[uint32]
	SecureMACCount, MaxSecureMACs, ViolationCount model.Field[uint32]
	LastMAC                                       model.Field[net.HardwareAddr]
}

// ErrorDisabledPort retains the full CISCO-ERR-DISABLE-MIB index. Cause is
// the MIB enumeration label or the decimal code for an unknown extension.
type ErrorDisabledPort struct {
	Interface model.IfIndex
	VLAN      model.VLANIndex
	CauseID   model.Field[uint32]
	Cause     model.Field[string]
}
