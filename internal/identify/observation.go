// Package identify defines typed observations for one management scope.
package identify

import (
	"github.com/gatework/snmp/internal/model"
)

// System describes a device's observed SNMPv2-MIB system group.
type System struct {
	Name, Description model.Field[string]
	ObjectID          model.Field[model.OID]
	Services          model.Field[uint8]
	UptimeTicks       model.Field[uint32]
}

// Profile uses whatever identity observations were available. The caller
// should check the enclosing sample before trusting a fallback decision.
func (s System) Profile() (Profile, error) { return Match(s.Identity()) }

// Identity extracts the available discovery evidence.
func (s System) Identity() Identity {
	var id Identity
	if s.Description.State == model.Present {
		id.Description = s.Description.Value
	}
	if s.ObjectID.State == model.Present {
		id.ObjectID = s.ObjectID.Value
	}
	if s.Services.State == model.Present {
		id.Services = s.Services.Value
	}
	return id
}
