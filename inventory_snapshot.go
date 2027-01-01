package snmp

import (
	"context"
	"slices"
)

// InventorySnapshot groups independent identity and asset observations.
type InventorySnapshot struct {
	platform   Platform
	system     Sample[System]
	identity   Sample[Inventory]
	entities   Sample[[]Entity]
	components Sample[[]Component]
	aps        Sample[[]AccessPoint]
	radios     Sample[[]Radio]
}

func (s *CollectionSnapshot) collectAssets(ctx context.Context, d *Device, q InventoryQuery) {
	assets := &s.inventory
	assets.platform = d.Platform()
	assets.system = s.observe(ctx, "system", false, d.System)
	assets.identity = s.observe(ctx, "identity", false, d.Inventory)
	if q.Entities {
		assets.entities = s.observe(ctx, "entities", false, d.Chassis().Entities)
	}
	if q.Components {
		assets.components = s.observe(ctx, "components", false, d.Chassis().Components)
	}
	if q.Wireless {
		assets.aps = s.observe(ctx, "access_points", false, d.Wireless().AccessPoints)
		assets.radios = s.observe(ctx, "radios", false, d.Wireless().Radios)
	}
}

// Platform returns the read strategy and inferred product at discovery.
func (a InventorySnapshot) Platform() Platform { return a.platform }

// System returns the standard system group.
func (a InventorySnapshot) System() Sample[System] { return a.system }

// Identity returns the driver-selected hardware identity.
func (a InventorySnapshot) Identity() Sample[Inventory] {
	out := a.identity
	out.Data.MAC.Value = slices.Clone(out.Data.MAC.Value)
	return out
}

// Entities returns physical entities and their logical interface aliases.
func (a InventorySnapshot) Entities() Sample[[]Entity] {
	out := a.entities
	out.Data = slices.Clone(out.Data)
	for i := range out.Data {
		out.Data[i].Aliases = slices.Clone(out.Data[i].Aliases)
	}
	return out
}

// Components returns vendor-specific component identities.
func (a InventorySnapshot) Components() Sample[[]Component] {
	out := a.components
	out.Data = slices.Clone(out.Data)
	return out
}

// AccessPoints returns AP inventory and observed uplinks.
func (a InventorySnapshot) AccessPoints() Sample[[]AccessPoint] {
	out := a.aps
	out.Data = slices.Clone(out.Data)
	for i := range out.Data {
		ap := &out.Data[i]
		ap.MAC = slices.Clone(ap.MAC)
		ap.EthernetMAC.Value = slices.Clone(ap.EthernetMAC.Value)
		ap.Uplinks.Data = slices.Clone(ap.Uplinks.Data)
	}
	return out
}

// Radios returns observations including interfaces that could not be resolved.
func (a InventorySnapshot) Radios() Sample[[]Radio] {
	out := a.radios
	out.Data = slices.Clone(out.Data)
	for i := range out.Data {
		r := &out.Data[i]
		r.AP.Value = slices.Clone(r.AP.Value)
		r.DesiredSSID.Value = slices.Clone(r.DesiredSSID.Value)
	}
	return out
}

func (a InventorySnapshot) hasObservations() bool {
	sys, id := a.system.Data, a.identity.Data
	return len(a.entities.Data) > 0 || len(a.components.Data) > 0 || len(a.aps.Data) > 0 || len(a.radios.Data) > 0 ||
		sys.Name.State == Present || sys.ObjectID.State == Present || sys.Description.State == Present ||
		sys.Services.State == Present || sys.UptimeTicks.State == Present ||
		id.Model.State == Present || id.Serial.State == Present || id.SerialCandidate.State == Present ||
		id.Version.State == Present || id.MAC.State == Present
}
