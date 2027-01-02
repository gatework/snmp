package driver

import (
	"context"
	"strings"

	"github.com/gatework/snmp/internal/inventory"
)

// EntityAlias identifies a port in one logical context of a physical entity.
// A zero logical index denotes the default mapping.
type EntityAlias = inventory.EntityAlias

// Entity is a physical component. Parent zero denotes a root component.
type Entity = inventory.Entity

func entityColumns() []Symbol {
	return []Symbol{entPhysicalContainedIn, entPhysicalParentRelPos, entPhysicalName, entPhysicalDescr, entPhysicalMfgName,
		entPhysicalModelName, entPhysicalSerialNum, entPhysicalHardwareRev, entPhysicalFirmwareRev, entPhysicalSoftwareRev, entAliasMappingIdentifier}
}

// Entities joins ENTITY-MIB components and interface aliases without
// assuming a physical component index is an interface index.
func (c *Client) Entities(ctx context.Context) (Sample[[]Entity], error) {
	ctx = c.operation(ctx)
	t := project(ctx, c.reader, entPhysicalClass)
	t.load(ctx, entityColumns()...)
	aliases := t.entityAliases()
	var rows []Entity
	for _, k := range t.keys() {
		id, err := ParseIfIndex(k)
		if err != nil {
			t.invalid(t.primary, k)
			continue
		}
		rows = append(rows, t.entity(k, uint32(id), aliases[uint32(id)]))
	}
	return t.finish(rows)
}

func (t *projection) entity(k Index, id uint32, aliases []EntityAlias) Entity {
	parent := t.number(entPhysicalContainedIn, k)
	if parent.State == Present && (parent.Value == id || parent.Value > 2147483647) {
		parent.State = Invalid
		t.invalid(entPhysicalContainedIn, k)
	}
	return Entity{
		ID: id, Class: t.number(entPhysicalClass, k), Parent: parent,
		Position: t.cell(entPhysicalParentRelPos, k, capInt32),
		Name:     t.text(entPhysicalName, k), Description: t.text(entPhysicalDescr, k),
		Manufacturer: t.text(entPhysicalMfgName, k), Model: t.text(entPhysicalModelName, k),
		Serial: t.text(entPhysicalSerialNum, k), HardwareRevision: t.text(entPhysicalHardwareRev, k),
		FirmwareRevision: t.text(entPhysicalFirmwareRev, k), SoftwareRevision: t.text(entPhysicalSoftwareRev, k),
		Aliases: aliases,
	}
}

func (t *projection) entityAliases() map[uint32][]EntityAlias {
	out := make(map[uint32][]EntityAlias)
	root, _ := t.directory().Resolve(ifIndex)
	for _, k := range SortedIndices(t.columns[entAliasMappingIdentifier].Data) {
		parts, err := indexParts(k, 2)
		if err != nil || !portNumber(parts[0]) || parts[1] > 2147483647 {
			t.invalid(entAliasMappingIdentifier, k)
			continue
		}
		ptr := t.cell(entAliasMappingIdentifier, k, objectID)
		if ptr.State != Present || !strings.HasPrefix(string(ptr.Value), string(root)+".") {
			continue
		}
		suffix, err := ptr.Value.IndexUnder(root)
		if err != nil {
			t.invalid(entAliasMappingIdentifier, k)
			continue
		}
		idx, err := ParseIfIndex(suffix)
		if err != nil {
			t.invalid(entAliasMappingIdentifier, k)
			continue
		}
		out[parts[0]] = append(out[parts[0]], EntityAlias{Logical: parts[1], Interface: idx})
	}
	return out
}

// Sensor preserves the integer measurement, decimal scale and precision from
// ENTITY-SENSOR-MIB. Status and units distinguish unavailable readings from zero.
type Sensor = inventory.Sensor

// Health returns raw component readings, including signed temperatures.
func (c *Client) Health(ctx context.Context) (Sample[[]Sensor], error) {
	ctx = c.operation(ctx)
	t := project(ctx, c.reader, entPhySensorValue)
	t.load(ctx, entPhySensorType, entPhySensorScale, entPhySensorPrecision, entPhySensorOperStatus, entPhySensorUnitsDisplay, entPhySensorValueTimeStamp, entPhySensorValueUpdateRate)
	var rows []Sensor
	for _, k := range t.keys() {
		idx, err := ParseIfIndex(k)
		if err != nil {
			t.invalid(t.primary, k)
			continue
		}
		rows = append(rows, Sensor{
			EntityID: uint32(idx), Value: t.cell(entPhySensorValue, k, capInt32),
			Type: t.number(entPhySensorType, k), Scale: t.number(entPhySensorScale, k),
			Precision: t.cell(entPhySensorPrecision, k, capInt32), Status: t.number(entPhySensorOperStatus, k),
			Units: t.text(entPhySensorUnitsDisplay, k), TimestampTicks: t.number(entPhySensorValueTimeStamp, k),
			UpdateRateMillis: t.number(entPhySensorValueUpdateRate, k),
		})
	}
	return t.finish(rows)
}
