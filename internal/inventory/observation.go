// Package inventory defines typed observations for one management scope.
package inventory

import (
	"github.com/gatework/snmp/internal/model"
)

// Entity is a physical component. Parent zero denotes a root component.
type Entity struct {
	ID                                                   uint32
	Parent, Class                                        model.Field[uint32]
	Position                                             model.Field[int32]
	Name, Description, Manufacturer, Model, Serial       model.Field[string]
	HardwareRevision, FirmwareRevision, SoftwareRevision model.Field[string]
	Aliases                                              []EntityAlias
}

// EntityAlias identifies a port in one logical context of a physical entity.
// A zero logical index denotes the default mapping.
type EntityAlias struct {
	Logical   uint32
	Interface model.IfIndex
}

// Sensor preserves the integer measurement, decimal scale and precision from
// ENTITY-SENSOR-MIB. Status and units distinguish unavailable readings from zero.
type Sensor struct {
	EntityID                                              uint32
	Value, Precision                                      model.Field[int32]
	Type, Scale, Status, TimestampTicks, UpdateRateMillis model.Field[uint32]
	Units                                                 model.Field[string]
}

// PowerSupply preserves vendor-specific type and status descriptions.
type PowerSupply struct {
	Type, Status model.Field[string]
}

// EnvironmentReading identifies one physical source. Index is empty for scalars.
type EnvironmentReading struct {
	Source model.Symbol
	Index  model.Index
	Value  model.Value
}

// Environment summarizes the fan bank and first two supplies. Readings retain
// the original typed values, including observations outside those two slots.
type Environment struct {
	Fan           model.Field[string]
	PowerSupplies [2]PowerSupply
	Readings      []EnvironmentReading
}

// ResourceUsage records percent busy and memory sizes in bytes. Total memory
// uses pools for which free memory was observed, as in CiscoStats.
type ResourceUsage struct {
	Busy5s, Busy1m, Busy5m                       model.Field[uint64]
	FreeBytes, UsedBytes, TotalBytes, FlashBytes model.Field[uint64]
	BootVersion                                  model.Field[string]
}
