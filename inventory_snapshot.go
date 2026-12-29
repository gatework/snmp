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
	assets.system = observe(ctx, s, "system", false, d.System)
	assets.identity = observe(ctx, s, "identity", false, d.Inventory)
	if q.Entities {
		assets.entities = observe(ctx, s, "entities", false, d.Chassis().Entities)
	}
	if q.Components {
		assets.components = observe(ctx, s, "components", false, d.Chassis().Components)
	}
	if q.Wireless {
		assets.aps = observe(ctx, s, "access_points", false, d.Wireless().AccessPoints)
		assets.radios = observe(ctx, s, "radios", false, d.Wireless().Radios)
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
