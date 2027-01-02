package snmp

import (
	"context"

	"github.com/gatework/snmp/internal/wireless"
)

// SSID is one advertised or configured network. Name holds raw octets.
// Slot identifies the network on the AP or interface.
type SSID = wireless.SSID

// SSIDs reads the current view's WLAN table. Repeated names remain separate
// when the device advertises them on different interfaces or BSSIDs.
func (o Wireless) SSIDs(ctx context.Context) (Sample[[]SSID], error) {
	return o.d.engine.SSIDs(ctx)
}

// AccessPoint identifies an AP by the MAC in its source index. Controller tags
// and uplinks are separate from its display name.
type AccessPoint = wireless.AccessPoint

// APUplink reports a controller's CDP neighbor for one access point.
type APUplink = wireless.APUplink

// ClientStatistics retains the full station index and the source's counter
// direction. Perspective is "station", "access-point" or unspecified.
type ClientStatistics = wireless.ClientStatistics

// AccessPoints joins AP inventory, site, policy and RF tags and CDP uplinks.
// Uplinks have independent coverage and follow numeric device index order.
func (o Wireless) AccessPoints(ctx context.Context) (Sample[[]AccessPoint], error) {
	if err := o.d.engine.CheckOpen(ctx); err != nil {
		return Sample[[]AccessPoint]{}, err
	}
	return wireless.ReadAccessPoints(ctx, o.d.engine.ReadOperation(ctx), o.d.engine.Provider(ctx, "wireless"))
}

// ClientStatistics collects counters, signal measurements and rates in bit/s.
// Distinct BSSIDs, interfaces and SSIDs retain separate observations.
func (o Wireless) ClientStatistics(ctx context.Context) (Sample[[]ClientStatistics], error) {
	if err := o.d.engine.CheckOpen(ctx); err != nil {
		return Sample[[]ClientStatistics]{}, err
	}
	return wireless.ReadClientStatistics(ctx, o.d.engine.ReadOperation(ctx), o.d.engine.Provider(ctx, "wireless"))
}
