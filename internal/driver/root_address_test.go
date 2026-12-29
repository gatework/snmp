package driver

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"sync"
	"testing"
)

func TestRecordedRootAddress(t *testing.T) {
	blob, e := os.ReadFile("../../testdata/root_addresses.json")
	if e != nil {
		t.Fatal(e)
	}
	var baseline struct {
		Roots []struct {
			componentFixture
			Address   string
			Confirmed []netip.Addr
		}
	}
	if e = json.Unmarshal(blob, &baseline); e != nil || len(baseline.Roots) < 15 {
		t.Fatal(e, len(baseline.Roots))
	}
	for _, tc := range baseline.Roots {
		t.Run(tc.Class, func(t *testing.T) {
			c := componentClient(t, tc.componentFixture)
			address, err := c.RootAddress(t.Context(), tc.Confirmed...)
			if err != nil {
				t.Fatal(err)
			}
			expected := Field[netip.Addr]{State: Absent}
			if tc.Address != "" {
				expected = Field[netip.Addr]{State: Present, Value: netip.MustParseAddr(tc.Address)}
			}
			if expected != address {
				t.Errorf("got %v want %v", address, expected)
			}
		})
	}
}

func TestRootAddressIsolation(t *testing.T) {
	first := netip.MustParseAddr("192.0.2.1")
	second := netip.MustParseAddr("192.0.2.2")
	tc := componentFixture{Class: "layer3", Columns: map[string]any{
		"router_ip": first.String(), "ospf_ip": map[string]any{"192.0.2.1.0": first.String(), "192.0.2.2.0": second.String()},
	}}
	c := componentClient(t, tc)
	var group sync.WaitGroup
	for _, addr := range []netip.Addr{first, second} {
		group.Go(func() {
			got, err := c.RootAddress(t.Context(), addr)
			if err != nil || got.State != Present || got.Value != addr {
				t.Errorf("address %v error %v", got, err)
			}
		})
	}
	group.Wait()
	if f, err := c.RootAddress(t.Context()); err != nil || f.State != Absent {
		t.Fatal(f, err)
	}
	c = componentClient(t, tc, "ospf_ip")
	if f, err := c.RootAddress(t.Context(), first); !errors.Is(err, ErrIncomplete) || f.State == Present {
		t.Fatal(f, err)
	}
	ctx, stop := context.WithCancel(t.Context())
	stop()
	if _, err := c.RootAddress(ctx); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := c.RootAddress(t.Context()); !errors.Is(err, ErrClosed) {
		t.Fatal(err)
	}
}
