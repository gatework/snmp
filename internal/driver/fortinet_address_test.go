package driver

import (
	"errors"
	"testing"
)

func TestFortinetAddressOwnership(t *testing.T) {
	t.Parallel()
	const ip = "192.0.2.10"
	rows := []capRecord{
		{mplsL3VpnVRFOperStatus, vrfRed, capUint(1)},
		{mplsL3VpnVRFOperStatus, vrfBlue, capUint(1)},
		{mplsL3VpnIfConfRowStatus, vrfRed + ".4", capUint(1)},
		{mplsL3VpnIfConfRowStatus, vrfBlue + ".5", capUint(1)},
		{ipAdEntIfIndex, ip, capUint(6)},
		{ipAdEntIfIndex, ip + ".2", capUint(4)},
		{ipAdEntIfIndex, ip + ".10", capUint(5)},
		{ipAdEntNetMask, ip + ".2", capBytes(255, 255, 255, 0)},
		{ipAdEntNetMask, ip + ".10", capBytes(255, 255, 255, 248)},
	}
	ctx := t.Context()
	c := vrfClient(t, "layer3.fortinet", "", nil, rows...)
	addrs, err := c.Addresses(ctx)
	if err != nil || addrs.Completion != Complete || len(addrs.Data) != 3 || addrs.Data[0].Prefix.State != Absent {
		t.Fatal(addrs, err)
	}
	for _, tc := range []struct {
		vrf    string
		port   IfIndex
		key    Index
		prefix string
	}{
		{"red", 4, ip + ".2", "192.0.2.0/24"},
		{"blue", 5, ip + ".10", "192.0.2.8/29"},
	} {
		got, err := c.VRFAddresses(ctx, tc.vrf, nil)
		if err != nil || len(got.Data) != 1 || got.Data[0].Address.String() != ip || got.Data[0].Key != tc.key || got.Data[0].Interface.Value != tc.port {
			t.Fatal(got, err)
		}
		nets, err := c.VRFSubnets(ctx, tc.vrf, nil)
		if err != nil || len(nets.Data) != 1 || nets.Data[0].Prefix.String() != tc.prefix || nets.Data[0].Interface.Value != tc.port {
			t.Fatal(nets, err)
		}
	}

	standard := vrfClient(t, "standard", "", nil, rows...)
	if got, err := standard.Addresses(ctx); !errors.Is(err, ErrMalformed) || len(got.Data) != 1 || got.Data[0].Key != ip {
		t.Fatal(got, err)
	}
	partial := vrfClient(t, "layer3.fortinet", "", map[Symbol]Completion{ipAdEntNetMask: Partial}, rows...)
	if got, err := partial.Addresses(ctx); !errors.Is(err, ErrIncomplete) || got.Completion != Partial || len(got.Data) != 3 || got.Data[0].Prefix.State != Unknown {
		t.Fatal(got, err)
	}
}

func TestFortinetMalformedIPv4(t *testing.T) {
	t.Parallel()
	c := vrfClient(t, "layer3.fortinet", "", nil,
		capRecord{ipAdEntIfIndex, "192.0.2.256.1", capUint(2)},
		capRecord{ipAdEntIfIndex, "192.0.2.1.1.1", capUint(2)},
		capRecord{ipAdEntIfIndex, "198.51.100.1.1000", capUint(6)},
		capRecord{ipAdEntNetMask, "198.51.100.1.1", capBytes(255, 255, 255, 0)})
	got, err := c.Addresses(t.Context())
	if !errors.Is(err, ErrMalformed) || got.Completion != Partial || len(got.Data) != 1 ||
		got.Data[0].Key != "198.51.100.1.1000" || got.Data[0].Prefix.State != Absent {
		t.Fatal(got, err)
	}
}
