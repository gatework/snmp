package routing

import "github.com/gatework/snmp/internal/model"

// Usable reports whether a binding can participate in address correlation.
// It checks source-specific invalid, local and unresolved states. Callers
// correlating Ethernet identities must separately require six address bytes.
func (b NeighborBinding) Usable() bool {
	if !b.Address.IsValid() || b.Address.IsUnspecified() || b.Address.IsMulticast() ||
		b.PhysicalAddress.State != model.Present || b.Type.State == model.Invalid || b.State.State == model.Invalid ||
		b.Valid.State == model.Invalid || b.Valid.State == model.Present && !b.Valid.Value {
		return false
	}
	// A state of unknown(6) is normal for IPv4 ARP. Invalid(5) and
	// incomplete(7) cannot establish a binding.
	if b.State.State == model.Present && (b.State.Value == 0 || b.State.Value == 5 || b.State.Value >= 7) {
		return false
	}
	if b.Type.State == model.Present {
		switch b.Source {
		case "IPV6-MIB::ipv6NetToMediaPhysAddress":
			// This MIB uses dynamic(2), static(3), local(4).
			if b.Type.Value == 0 || b.Type.Value >= 4 {
				return false
			}
		default:
			if b.Type.Value == 0 || b.Type.Value == 2 || b.Type.Value >= 5 {
				return false
			}
		}
	}
	mac := b.PhysicalAddress.Value
	zero, broadcast := true, len(mac) == 6
	for _, n := range mac {
		zero = zero && n == 0
		broadcast = broadcast && n == 255
	}
	return !zero && !broadcast
}
