package driver

import (
	"context"
	"net"

	"github.com/gatework/snmp/internal/query"
	"github.com/gatework/snmp/internal/wireless"
)

// SSIDs preserves the SSID's octets and the complete source index.
func (c *Client) SSIDs(ctx context.Context) (Sample[[]wireless.SSID], error) {
	ctx = c.operation(ctx)
	if err := c.CheckOpen(ctx); err != nil {
		return Sample[[]wireless.SSID]{}, err
	}
	source := c.strategy(ctx).wireless.ssid
	if source == "" {
		return Sample[[]wireless.SSID]{Completion: Unsupported}, ErrUnsupported
	}
	t := c.projectLeaf(ctx, source, query.Selection{})
	switch c.Provider(ctx, "wireless") {
	case "layer3.meraki":
		return t.finish(t.merakiSSIDs(ctx))
	case "layer3.arubainstant":
		return t.finish(t.instantSSIDs(ctx))
	}
	var rows []wireless.SSID
	for _, k := range t.keys() {
		idx, err := ParseIfIndex(k)
		if err != nil {
			t.invalid(source, k)
			continue
		}
		rows = append(rows, wireless.SSID{Key: k, Source: source, Name: t.octets(source, k),
			Interface: Field[IfIndex]{State: Present, Value: idx}})
	}
	return t.finish(rows)
}

func (t *projection) instantSSIDs(ctx context.Context) []wireless.SSID {
	t.load(ctx, aiWlanMACAddress)
	var rows []wireless.SSID
	for _, k := range t.keys() {
		mac, tail, ok := indexedMAC(k, 1)
		if !ok {
			t.invalid(t.primary, k)
			continue
		}
		rows = append(rows, wireless.SSID{
			Key: k, Source: t.primary, Name: t.octets(t.primary, k),
			AP:    Field[net.HardwareAddr]{State: Present, Value: mac},
			Slot:  Field[uint32]{State: Present, Value: tail[0]},
			BSSID: t.cell(aiWlanMACAddress, k, MAC),
		})
	}
	return rows
}
