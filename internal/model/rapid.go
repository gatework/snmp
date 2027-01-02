package model

// RapidTagging contains the RAPID-CITY port settings that determine egress
// tagging. PortType applies only on agents without PerformTagging.
type RapidTagging struct {
	PerformTagging, UntagDefault, PortType Field[uint32]
}

// Untagged reports the egress policy for a VLAN independently of membership.
// A PVID is necessary only when the port tags the PVID differently.
func (r RapidTagging) Untagged(vlan VLANIndex, pvid Field[VLANIndex]) Field[bool] {
	mode := r.PerformTagging
	if mode.State == Absent {
		return rapidFlag(r.PortType) // access(1) or trunk(2)
	}
	if mode.State != Present {
		return Field[bool]{State: mode.State}
	}
	switch mode.Value {
	case 1: // PerformTagging enabled, possibly excepting the PVID.
		if native := rapidFlag(r.UntagDefault); !native.Value {
			return native
		}
	case 2: // Untag all VLANs.
		return Field[bool]{State: Present, Value: true}
	case 3, 4: // tagPvidOnly or untagPvidOnly
	default:
		return Field[bool]{State: Invalid}
	}
	if pvid.State != Present {
		return Field[bool]{State: Unknown}
	}
	untagged := vlan == pvid.Value
	if mode.Value == 3 {
		untagged = !untagged
	}
	return Field[bool]{State: Present, Value: untagged}
}

func rapidFlag(v Field[uint32]) Field[bool] {
	if v.State != Present {
		return Field[bool]{State: v.State}
	}
	if v.Value != 1 && v.Value != 2 {
		return Field[bool]{State: Invalid}
	}
	return Field[bool]{State: Present, Value: v.Value == 1}
}
