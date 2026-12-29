package snmp

import (
	"context"

	"github.com/gatework/snmp/internal/inventory"
	"github.com/gatework/snmp/internal/wireless"
)

// ResourceUsage groups CPU, memory, flash and boot measurements.
type ResourceUsage = inventory.ResourceUsage

// Resources observes CPU and memory on supported device profiles.
func (o Chassis) Resources(ctx context.Context) (Sample[ResourceUsage], error) {
	return o.d.engine.Resources(ctx)
}

// Chassis describes physical containment and sensors.
type Chassis struct{ d *Device }

// Entities returns physical components including interface aliases.
func (o Chassis) Entities(ctx context.Context) (Sample[[]Entity], error) {
	return o.d.engine.Entities(ctx)
}

// Health returns environmental observations with units and scale.
func (o Chassis) Health(ctx context.Context) (Sample[[]Sensor], error) { return o.d.engine.Health(ctx) }

// EntityID identifies one ENTITY-MIB component.
type EntityID uint32

// Get finds a component by physical index, preserving partial observations.
func (o Chassis) Get(ctx context.Context, id EntityID) (Sample[Entity], error) {
	if id == 0 {
		return Sample[Entity]{}, ErrMalformed
	}
	rows, err := o.Entities(ctx)
	return findRow(rows, err, func(row Entity) bool { return EntityID(row.ID) == id })
}

// Wireless exposes radio inventory and association tables.
type Wireless struct{ d *Device }

// Radios enumerates each radio under its owning access point.
func (o Wireless) Radios(ctx context.Context) (Sample[[]Radio], error) {
	return o.d.engine.RadioInventory(ctx)
}

// Associations enumerates wireless station associations.
func (o Wireless) Associations(ctx context.Context) (Sample[[]Association], error) {
	return o.d.engine.Associations(ctx)
}

// Access exposes DSL and cable equipment.
type Access struct{ d *Device }

// ADSLChannels reads downstream and upstream channel measurements.
func (o Access) ADSLChannels(ctx context.Context) (Sample[[]ADSLChannel], error) {
	return o.d.engine.ADSLChannels(ctx)
}

// CableModem returns DOCSIS modem inventory.
func (o Access) CableModem(ctx context.Context) (Sample[Inventory], error) {
	return o.d.engine.CableModem(ctx)
}

// DOCSISHeadend lists registered modems and status.
func (o Access) DOCSISHeadend(ctx context.Context) (Sample[DOCSISHeadend], error) {
	return o.d.engine.DOCSISHeadend(ctx)
}

// Services describes overlay and attachment services.
type Services struct{ d *Device }

// Bindings lists service and local interface associations.
func (o Services) Bindings(ctx context.Context) (Sample[[]ServiceBinding], error) {
	return o.d.engine.ServiceBindings(ctx)
}

// Topology joins link-layer neighbors with their local interfaces.
type Topology struct{ d *Device }

// Neighbors reads the selected protocols. Defaults come from the device driver.
func (o Topology) Neighbors(ctx context.Context, protocols ...NeighborProtocol) (Sample[[]Neighbor], error) {
	return o.d.engine.Neighbors(ctx, protocols...)
}

func findRow[T any](rows Sample[[]T], err error, match func(T) bool) (Sample[T], error) {
	out := Sample[T]{Completion: rows.Completion, ObservedAt: rows.ObservedAt}
	for _, row := range rows.Data {
		if match(row) {
			out.Data = row
			return out, err
		}
	}
	if err == nil && rows.Completion == Complete {
		err = ErrMissing
	}
	return out, err
}

// WirelessAddress joins controller-reported station and access point addresses.
type WirelessAddress = wireless.Address

// Addresses retains the original row key for each IP and MAC association.
func (o Wireless) Addresses(ctx context.Context) (Sample[[]WirelessAddress], error) {
	return o.d.engine.WirelessAddresses(ctx)
}
