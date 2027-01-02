package driver

import (
	"errors"
	"testing"
)

func TestEndpointIngressSources(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		platform               string
		first, source, mapping Symbol
		key                    Index
	}{
		{"layer3.sonic", dot1qPvid, dot1qPvid, dot1dBasePortIfIndex, "0"},
		{"layer3.arubacx", ieeePVID, ieeePVID, ieeePortInterface, "1.2"},
		{"layer3.voss", dot1qPvid, rapidPVID, "", "9"},
	} {
		t.Run(tc.platform, func(t *testing.T) {
			t.Parallel()
			f := newSwitchFixture(t, tc.platform, tc.first, ieeeEgress, ieeeStaticEgress, dot1qVLANCurrentEgressPorts, dot1qVLANStaticEgressPorts, rapidVLANMembers)
			f.put(t, tc.source, tc.key, capUint(120))
			if tc.mapping != "" {
				f.put(t, tc.mapping, tc.key, capUint(9))
			}
			c := f.client(t)
			got, ingress, err := c.EndpointVLANs(t.Context())
			if err != nil || got.Completion != Complete || len(got.Data) != 0 || ingress.Completion != Complete || ingress.Data[9].PVID.Value != 120 {
				t.Fatal(got, ingress, err)
			}
			single, err := c.PVID(t.Context(), 9)
			if err != nil || single.Data != ingress.Data[9] {
				t.Fatal(single, ingress, err)
			}
			f.tables[switchRoot(t, tc.first)] = Partial
			_, partial, err := f.client(t).EndpointVLANs(t.Context())
			if !errors.Is(err, ErrIncomplete) || partial.Completion != Partial || tc.first != tc.source && len(partial.Data) != 0 {
				t.Fatal(partial, err)
			}
		})
	}
}

func TestEndpointExtremeInference(t *testing.T) {
	t.Parallel()
	f := newSwitchFixture(t, "layer3.extreme", dot1qVLANCurrentEgressPorts, dot1qVLANStaticEgressPorts, dot1qPvid, extremeTagged)
	f.put(t, ifIndex, "1001", capUint(1001))
	f.put(t, extremeVLANID, "1000008", capUint(21))
	f.put(t, extremeUntagged, "1000008.1", capBytes(0x80))
	_, ingress, err := f.client(t).EndpointVLANs(t.Context())
	if err != nil || ingress.Completion != Complete || !ingress.Data[1001].Inferred || ingress.Data[1001].PVID.Value != 21 {
		t.Fatal(ingress, err)
	}
	f.put(t, extremeVLANID, "1000009", capUint(22))
	f.put(t, extremeUntagged, "1000009.1", capBytes(0x80))
	_, ingress, err = f.client(t).EndpointVLANs(t.Context())
	if !errors.Is(err, ErrMalformed) || ingress.Completion != Partial || ingress.Data[1001].Inferred || ingress.Data[1001].PVID.State != Invalid {
		t.Fatal(ingress, err)
	}
}

func TestEndpointIngressRequiresCompleteMapping(t *testing.T) {
	t.Parallel()
	f := newSwitchFixture(t, "", dot1qVLANCurrentEgressPorts, dot1qVLANStaticEgressPorts)
	f.put(t, dot1dBasePortIfIndex, "1", capUint(9))
	f.put(t, dot1qPvid, "1", capUint(101))
	f.put(t, dot1qPvid, "2", capUint(102))
	_, ingress, err := f.client(t).EndpointVLANs(t.Context())
	if !errors.Is(err, ErrIncomplete) || ingress.Completion != Partial || ingress.Data[9].PVID.Value != 101 {
		t.Fatal(ingress, err)
	}
	f.tables[switchRoot(t, dot1dBasePortIfIndex)] = Partial
	_, ingress, err = f.client(t).EndpointVLANs(t.Context())
	if !errors.Is(err, ErrIncomplete) || ingress.Completion != Partial || len(ingress.Data) != 0 {
		t.Fatal(ingress, err)
	}
}
