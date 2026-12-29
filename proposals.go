package snmp

import (
	"github.com/gatework/snmp/internal/model"
)

// SetName changes the system name.
func SetName(name string) Change { return Change{Intent{Action: ActionSetName, Text: name}} }

// SetLocation changes the physical location.
func SetLocation(location string) Change {
	return Change{Intent{Action: ActionSetLocation, Text: location}}
}

// SetContact changes the system contact.
func SetContact(contact string) Change {
	return Change{Intent{Action: ActionSetContact, Text: contact}}
}

// SetPortAlias changes the IF-MIB interface alias.
func SetPortAlias(id IfIndex, alias string) Change {
	return Change{Intent{Action: ActionSetPortAlias, Interface: id, Text: alias}}
}

// SetPortName changes a device-local port label selected by ifIndex.
func SetPortName(id IfIndex, name string) Change {
	return Change{Intent{Action: ActionSetPortName, Interface: id, Text: name}}
}

// SetPortAdmin changes the desired administrative state.
func SetPortAdmin(id IfIndex, up bool) Change {
	return Change{Intent{Action: ActionSetPortAdmin, Interface: id, Enabled: up}}
}

// Duplex is an administrative duplex selection.
type Duplex = model.Duplex

const (
	// AutoDuplex selects negotiation.
	AutoDuplex Duplex = "auto"
	// FullDuplex requests simultaneous transmission and reception.
	FullDuplex Duplex = "full"
	// HalfDuplex requests half-duplex operation.
	HalfDuplex Duplex = "half"
)

// SetPortDuplex requests a duplex setting for an unambiguous port.
func SetPortDuplex(id IfIndex, mode Duplex) Change {
	return Change{Intent{Action: ActionSetPortDuplex, Interface: id, Duplex: mode}}
}

// SetPortSpeed selects a rate in megabits per second. Zero requests negotiation.
func SetPortSpeed(id IfIndex, mbps uint32) Change {
	return Change{Intent{Action: ActionSetPortSpeed, Interface: id, Mbps: mbps}}
}

// SetMediaDuplex selects a specific MAU on a multi-media interface.
func SetMediaDuplex(key MediaKey, mode Duplex) Change {
	if key.Index == 0 {
		return Change{}
	}
	return Change{Intent{Action: ActionSetPortDuplex, Interface: key.Interface, MAU: key.Index, Duplex: mode}}
}

// SetMediaSpeed selects a specific MAU. Zero Mbps requests negotiation.
func SetMediaSpeed(key MediaKey, mbps uint32) Change {
	if key.Index == 0 {
		return Change{}
	}
	return Change{Intent{Action: ActionSetPortSpeed, Interface: key.Interface, MAU: key.Index, Mbps: mbps}}
}

// SetPortVLAN changes the port's access VLAN.
func SetPortVLAN(id IfIndex, vlan VLANID) Change {
	return Change{Intent{Action: ActionSetPortVLAN, Interface: id, VLAN: vlan}}
}

// SetPVID selects the ingress default VLAN.
func SetPVID(id IfIndex, vlan VLANID) Change {
	return Change{Intent{Action: ActionSetPVID, Interface: id, VLAN: vlan}}
}

// SetUntaggedVLAN selects the native VLAN on a supported port.
func SetUntaggedVLAN(id IfIndex, vlan VLANID) Change {
	return Change{Intent{Action: ActionSetUntaggedVLAN, Interface: id, VLAN: vlan}}
}

// SetTaggedVLAN adds or removes a tagged membership.
func SetTaggedVLAN(id IfIndex, vlan VLANID, member bool) Change {
	q := Intent{Action: ActionRemoveTaggedVLAN, Interface: id, VLAN: vlan}
	if member {
		q.Action = ActionAddTaggedVLAN
	}
	return Change{q}
}

// CreateVLAN requests creation where a reviewed driver supports it.
func CreateVLAN(id VLANID, name string) Change {
	return Change{Intent{Action: ActionCreateVLAN, VLAN: id, Text: name}}
}

// DeleteVLAN requests removal where a reviewed driver supports it.
func DeleteVLAN(id VLANID) Change {
	return Change{Intent{Action: ActionDeleteVLAN, VLAN: id}}
}

// SetVLANName requests a VLAN label change.
func SetVLANName(id VLANID, name string) Change {
	return Change{Intent{Action: ActionSetVLANName, VLAN: id, Text: name}}
}

// SetPower selects PoE admin state by PSE group and port.
func SetPower(group, port uint32, enabled bool) Change {
	return Change{Intent{Action: ActionSetPower, Group: group, Port: port, Enabled: enabled}}
}

// SetPortPower requests PoE admin state on devices with ifIndex-based power control.
func SetPortPower(id IfIndex, enabled bool) Change {
	return Change{Intent{Action: ActionSetPortPower, Interface: id, Enabled: enabled}}
}

// SetEntityAlias assigns an alias to a physical component by entPhysicalIndex.
func SetEntityAlias(index uint32, alias string) Change {
	return Change{Intent{Action: ActionSetEntityAlias, Entity: index, Text: alias}}
}

// SetAssetID assigns an asset identifier to a component by entPhysicalIndex.
func SetAssetID(index uint32, id string) Change {
	return Change{Intent{Action: ActionSetAssetID, Entity: index, Text: id}}
}

// SetCDP requests device-wide administrative state for Cisco Discovery Protocol.
func SetCDP(enabled bool) Change {
	return Change{Intent{Action: ActionSetCDP, Enabled: enabled}}
}

// SetCDPInterval selects the advertisement interval in seconds (5–254).
func SetCDPInterval(seconds uint8) Change {
	return Change{Intent{Action: ActionSetCDPInterval, Seconds: seconds}}
}

// SetCDPHoldTime selects the advertised lifetime in seconds (10–255).
func SetCDPHoldTime(seconds uint8) Change {
	return Change{Intent{Action: ActionSetCDPHoldTime, Seconds: seconds}}
}
