package switching

import "github.com/gatework/snmp/internal/model"

// VLAN preserves the VLAN index separately from the filtering database.
// Domain is populated only for CISCO-VTP-MIB.
type VLAN struct {
	Index                               VLANIndex
	Component, TimeMark, Domain, Status model.Field[uint32]
	DatabaseID                          model.Field[FDBID]
	Name                                model.Field[string]
	Source                              model.Symbol
}

// Membership separates ingress PVID from the two egress bitmaps. An unknown
// Untagged field must not be interpreted as evidence for tagged transmission.
type Membership struct {
	Index               model.Index // Original bitmap row. Vendor tables keyed by ifIndex leave Port unset.
	VLAN                VLANIndex
	Port                model.BridgePort
	Interface           model.Field[model.IfIndex]
	Component, TimeMark model.Field[uint32]
	PVID                model.Field[VLANIndex]
	Untagged            model.Field[bool]
	Source              model.Symbol
}

// Tagged preserves the evidence state of the untagged egress bitmap.
func (m Membership) Tagged() model.Field[bool] {
	return model.Field[bool]{State: m.Untagged.State, Value: m.Untagged.State == model.Present && !m.Untagged.Value}
}
