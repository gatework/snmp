package driver

import (
	"errors"
	"net/netip"
	"slices"
	"testing"
)

func TestSubnetRouteInterface(t *testing.T) {
	t.Parallel()
	const k = vrfRed + ".1.4.203.0.113.0.24.2.0.0.0.0"
	for _, tc := range []struct {
		name     string
		port     uint64
		coverage Completion
		want     Field[IfIndex]
		issue    error
	}{
		{"owner", 4, Complete, Field[IfIndex]{State: Present, Value: 4}, nil},
		{"other VRF", 6, Complete, Field[IfIndex]{State: Invalid}, ErrMalformed},
		{"not a member", 9, Complete, Field[IfIndex]{State: Invalid}, ErrMalformed},
		{"no interface", 0, Complete, Field[IfIndex]{State: Absent}, nil},
		{"unsupported", 0, Unsupported, Field[IfIndex]{State: Unknown}, nil},
		{"interrupted", 0, Partial, Field[IfIndex]{State: Unknown}, ErrIncomplete},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			rows := []capRecord{
				{mplsL3VpnVRFOperStatus, vrfRed, capUint(1)}, {mplsL3VpnVRFOperStatus, vrfBlue, capUint(1)},
				{mplsL3VpnIfConfRowStatus, vrfRed + ".4", capUint(1)}, {mplsL3VpnIfConfRowStatus, vrfBlue + ".6", capUint(1)},
				{vrfMPLSRouteProto, k, capUint(2)},
			}
			if tc.coverage == Complete {
				rows = append(rows, capRecord{vrfMPLSRouteIf, k, capUint(tc.port)})
			}
			c := vrfClient(t, "layer3.cisco", "", map[Symbol]Completion{vrfMPLSRouteIf: tc.coverage}, rows...)
			nets, err := c.VRFSubnets(t.Context(), "red", nil)
			if !errors.Is(err, tc.issue) || len(nets.Data) != 1 || (nets.Completion == Partial) != (tc.issue != nil) {
				t.Fatal(nets, err)
			}
			s := nets.Data[0]
			var want []IfIndex
			if tc.want.State == Present {
				want = []IfIndex{tc.want.Value}
			}
			if !slices.Equal(s.Interfaces, want) || s.Interface != tc.want || s.Prefix != netip.MustParsePrefix("203.0.113.0/24") || !slices.Equal(s.Sources, []string{"route"}) {
				t.Fatal(s, err)
			}
		})
	}
}

func TestSubnetSharedPrefix(t *testing.T) {
	t.Parallel()
	for _, ports := range [][3]uint64{{4, 7, 4}, {7, 4, 7}, {7, 7, 7}} {
		records := []capRecord{{mplsL3VpnVRFOperStatus, vrfRed, capUint(1)}, {mplsL3VpnIfConfRowStatus, vrfRed + ".4", capUint(1)}, {mplsL3VpnIfConfRowStatus, vrfRed + ".7", capUint(1)}}
		for i, id := range ports {
			key := "192.0.2.10." + numberKey(uint32(i+1))
			records = append(records, capRecord{ipAdEntIfIndex, key, capUint(id)}, capRecord{ipAdEntNetMask, key, capBytes(255, 255, 255, 0)})
		}
		c := vrfClient(t, "layer3.fortinet", "", nil, records...)
		nets, err := c.VRFSubnets(t.Context(), "red", nil)
		if err != nil || nets.Completion != Complete || len(nets.Data) != 1 {
			t.Fatal(nets, err)
		}
		s := nets.Data[0]
		if ports[0] == ports[1] {
			if s.Interface.State != Present || s.Interface.Value != 7 || !slices.Equal(s.Interfaces, []IfIndex{7}) {
				t.Fatal(s)
			}
		} else if s.Interface.State != Unknown || s.Interface.Value != 0 || !slices.Equal(s.Interfaces, []IfIndex{4, 7}) {
			t.Fatal(s)
		}
	}
}

func TestVOSSRouteExplicitOwner(t *testing.T) {
	t.Parallel()
	const route = "1.192.0.2.0.24.0.1.192.0.2.1"
	for _, port := range []uint64{7, 8} {
		c := vrfClient(t, "layer3.voss", "mgmt42", nil,
			capRecord{vrfRCName, "42", capText("red")}, capRecord{vrfRCContext, "42", capText("mgmt42")},
			capRecord{vrfRCName, "43", capText("blue")}, capRecord{vrfRCVLANID, "100", capUint(43)},
			capRecord{vrfRCVLANIf, "100", capUint(port)},
			capRecord{ipAdEntIfIndex, "192.0.2.1", capUint(8)},
			capRecord{inetCidrRouteProto, route, capUint(2)}, capRecord{inetCidrRouteIfIndex, route, capUint(7)})
		got, err := c.VRFSubnets(t.Context(), "red", nil)
		if !errors.Is(err, ErrMalformed) || got.Completion != Partial || len(got.Data) > 0 {
			t.Fatal(port, got, err)
		}
	}
}
