package snmp

import (
	"context"

	"github.com/gatework/snmp/internal/inventory"
)

// Environment preserves the driver's fan summary and the first two supply slots.
type Environment = inventory.Environment

// PowerSupply describes one supply's reported type and operating state.
type PowerSupply = inventory.PowerSupply

// EnvironmentReading is a source cell used by the environmental projection.
type EnvironmentReading = inventory.EnvironmentReading

// Environment collects driver-specific fan and power supply observations.
// Use Health for scaled, individual ENTITY-SENSOR-MIB measurements.
func (o Chassis) Environment(ctx context.Context) (Sample[Environment], error) {
	return o.d.engine.Environment(ctx)
}
