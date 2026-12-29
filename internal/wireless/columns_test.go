package wireless

import (
	"errors"
	"slices"
	"testing"

	"github.com/gatework/snmp/internal/model"
	"github.com/gatework/snmp/internal/schema"
)

func TestClientLayouts(t *testing.T) {
	t.Parallel()
	const station = "0.1.2.3.4.255"
	const other = "10.11.12.13.14.15"
	for _, tc := range []struct {
		driver   string
		key      model.Index
		rate     model.Value
		expected []uint64
	}{
		{"layer2.airespace", station, model.Value{Kind: model.Octets, Bytes: []byte{1, 44}}, []uint64{300_000_000}},
		{"layer3.c9800", station, model.Value{Kind: model.Octets, Bytes: []byte{0, 54}}, []uint64{54_000_000}},
		{"layer3.aruba", station + "." + other, model.Value{Kind: model.Integer, Int: 3}, []uint64{5_500_000}},
		{"layer3.arubainstant", station, model.Value{Kind: model.Integer, Int: 72}, []uint64{72_000_000}},
		{"layer2.aerohive", "42." + station, model.Value{Kind: model.Integer, Int: 72500}, []uint64{72_500_000}},
		{"layer2.aironet", "42.3.65.0.66." + station, model.Value{Kind: model.Octets, Bytes: []byte{2, 11}}, []uint64{1_000_000, 5_500_000}},
		{"layer2.ruckusap", "42." + station, model.Value{}, nil},
		{"layer2.trapeze", station, model.Value{Kind: model.Unsigned, Uint: 540}, []uint64{54_000_000}},
	} {
		t.Run(tc.driver, func(t *testing.T) {
			t.Parallel()
			plan := Clients(tc.driver)
			if plan.RXBytes == "" {
				t.Fatal("missing plan")
			}
			for _, sym := range []model.Symbol{plan.RXBytes, plan.TXBytes, plan.RXPackets, plan.TXPackets, plan.RSSI, plan.SNR, plan.Quality, plan.Uptime, plan.Rate} {
				if sym == "" {
					continue
				}
				validate, err := (schema.Catalog{}).Check(sym, true)
				if err != nil {
					t.Fatal(sym, err)
				}
				if err := validate(tc.key); err != nil {
					t.Fatal(sym, err)
				}
			}
			decode, err := StationDecoder(schema.Catalog{}, plan.RXBytes)
			if err != nil {
				t.Fatal(err)
			}
			k, err := decode(tc.key)
			if err != nil || k.MAC.String() != "00:01:02:03:04:ff" {
				t.Fatal(k, err)
			}
			if tc.driver == "layer2.aironet" && (string(k.SSID.Value) != "A\x00B" || k.Interface.Value != 42) {
				t.Fatal(k)
			}
			if tc.driver == "layer3.aruba" && k.BSSID.Value.String() != "0a:0b:0c:0d:0e:0f" {
				t.Fatal(k)
			}
			if _, err := decode(tc.key + ".0"); !errors.Is(err, model.ErrMalformed) {
				t.Fatal(err)
			}
			if tc.expected == nil {
				return
			}
			if plan.RateDecoder == nil {
				t.Fatal("missing decoder")
			}
			rates, err := plan.RateDecoder(tc.rate)
			if err != nil || !slices.Equal(rates, tc.expected) {
				t.Fatal(rates, err)
			}
			if _, err := plan.RateDecoder(model.Value{Kind: model.Integer, Int: -1}); !errors.Is(err, model.ErrMalformed) {
				t.Fatal(err)
			}
		})
	}
}

func TestAPLayouts(t *testing.T) {
	t.Parallel()
	const key = "0.1.2.3.4.5"
	for _, id := range []string{"layer2.airespace", "layer3.c9800", "layer3.aruba", "layer3.arubainstant"} {
		c := APs(id)
		if c.Name == "" {
			t.Fatal("missing AP plan", id)
		}
		for _, sym := range []model.Symbol{c.Name, c.Model, c.Serial, c.Address, c.Ethernet, c.Site, c.Policy, c.RF, c.TagSource} {
			if sym == "" {
				continue
			}
			check, err := (schema.Catalog{}).Check(sym, true)
			if err != nil {
				t.Fatal(sym, err)
			}
			if err := check(key); err != nil {
				t.Fatal(sym, err)
			}
		}
	}
	for _, k := range []model.Index{key, "0.1.2.3.4.256.1", key + ".1.2", key + ".2147483648"} {
		if _, _, err := APKey(k, true); !errors.Is(err, model.ErrMalformed) {
			t.Fatal(k, err)
		}
	}
}
