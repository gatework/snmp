package inventory

import (
	"regexp"

	"github.com/gatework/snmp/internal/model"
)

// ComponentKind describes a row of a vendor's hardware inventory.
type ComponentKind string

// Kinds describe the explicit vendor table or a recognized platform name.
const (
	ComponentChassis     ComponentKind = "chassis"
	ComponentModule      ComponentKind = "module"
	ComponentPowerSupply ComponentKind = "power-supply"
	ComponentDisk        ComponentKind = "disk"
)

// Component is one observation, identified by its source column and native
// index. An index has meaning only within its source table and device view.
type Component struct {
	Source                                         model.Symbol
	Index                                          model.Index
	Kind                                           ComponentKind
	Name, Description, Model, Manufacturer, Serial model.Field[string]

	// F5OS disk and power supply indexes contain the platform name first.
	Platform, PartNumber, Revision, DiskType, DiskSize model.Field[string]

	// Foundry stacking modules have separate unit and slot index parts.
	Unit, Slot, ModuleType, PortCount model.Field[uint32]
	ModuleTypeName, Status            model.Field[string]
	Inserted                          model.Field[bool]
}

var f5PowerName = regexp.MustCompile("^psu-[0-9]+$")

// PlatformKind recognizes the component names used on F5OS appliances.
func PlatformKind(name string) ComponentKind {
	switch {
	case name == "platform":
		return ComponentChassis
	case f5PowerName.MatchString(name):
		return ComponentPowerSupply
	default:
		return ComponentModule
	}
}

// FoundryPresence interprets the zero-length status and serial number
// sent for an empty module slot and an unprogrammed EEPROM, respectively.
func FoundryPresence(c *Component) {
	c.Inserted = model.Field[bool]{State: c.Status.State, Value: c.Status.State == model.Present && c.Status.Value != ""}
	if c.Status.State == model.Present && c.Status.Value == "" {
		c.Status.State = model.Absent
	}
	if c.Serial.State == model.Present && c.Serial.Value == "" {
		c.Serial.State = model.Absent
	}
}
