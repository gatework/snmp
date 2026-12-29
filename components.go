package snmp

import (
	"context"

	"github.com/gatework/snmp/internal/inventory"
)

// Component is a source-qualified vendor inventory row. Source and Index
// together identify the row. A vendor can report one part in multiple tables.
type Component = inventory.Component

// ComponentKind classifies a vendor hardware observation.
type ComponentKind = inventory.ComponentKind

// Component classifications are independent of ENTITY-MIB class numbers.
const (
	ComponentChassis     = inventory.ComponentChassis
	ComponentModule      = inventory.ComponentModule
	ComponentPowerSupply = inventory.ComponentPowerSupply
	ComponentDisk        = inventory.ComponentDisk
)

// Components reads the discovered F5OS or Foundry hardware inventory.
// Use Entities for ENTITY-MIB objects. Unsupported views issue no requests.
func (o Chassis) Components(ctx context.Context) (Sample[[]Component], error) {
	return o.d.engine.Components(ctx)
}
