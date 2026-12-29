package driver

import (
	"errors"
	"net/netip"
	"slices"
	"testing"
)

func TestCapabilityLLDP(t *testing.T) {
	records := []capRecord{
		{lldpRemChassisID, "0.3.1", capBytes(0, 1, 2, 3, 4, 5)},
		{lldpRemChassisIDSubtype, "0.3.1", capUint(4)},
		{lldpRemPortID, "0.3.1", capText("Eth1")}, {lldpRemSysName, "0.3.1", capText("other")},
		{lldpRemManAddrIfSubtype, "0.3.1.1.4.192.0.2.1", capUint(2)},
		{lldpRemManAddrIfSubtype, "0.3.1.2.16.32.1.13.184.0.0.0.0.0.0.0.0.0.0.0.1", capUint(2)},
		{lldpRemManAddrIfSubtype, "0.3.1.6.6.1.2.3.4.5.6", capUint(2)},
		{lldpLocPortDesc, "3", capText("uplink")},
		{ifDescr, "11", capText("uplink")}, {ifDescr, "12", capText("uplink")},
		{ifAlias, "13", capText("uplink")}, {dot1dBasePortIfIndex, "3", capUint(21)},
		{lldpV2RemChassisID, "0.9.1.3", capText("duplicate")},
		{cdpCacheDeviceID, "14.1", capText("peer")}, {cdpCacheDevicePort, "14.1", capText("Gi2")},
		{cdpCacheAddressType, "14.1", capUint(1)}, {cdpCacheAddress, "14.1", capBytes(192, 0, 2, 2)},
	}
	c := capClient(t, "", nil, records...)
	s, err := c.Neighbors(t.Context(), LLDP, CDP, LLDP)
	if err != nil || len(s.Data) != 2 {
		t.Fatal(s, err)
	}
	a, b := s.Data[0], s.Data[1]
	if a.Inferred || a.Interface.State != Invalid || a.InterfaceSource != "" || len(a.ManagementAddresses) != 2 || a.ManagementAddresses[1].String() != "2001:db8::1" || len(a.ManagementMACs) != 1 {
		t.Fatal(a)
	}
	if b.Protocol != CDP || b.Name.Value != "peer" || len(b.ManagementAddresses) != 1 || b.ManagementAddresses[0].String() != "192.0.2.2" {
		t.Fatal(b)
	}
	if _, err := c.Neighbors(t.Context(), "other"); !errors.Is(err, ErrUnsupported) {
		t.Fatal(err)
	}
	c = capClient(t, "layer3.arista", nil, records...)
	s, err = c.Neighbors(t.Context())
	if err != nil || len(s.Data) != 1 || s.Data[0].Interface.Value != 21 || s.Data[0].InterfaceSource != dot1dBasePortIfIndex {
		t.Fatal(s, err)
	}
}

func TestCapabilityLLDPFallback(t *testing.T) {
	c := capClient(t, "", nil,
		capRecord{lldpRemChassisID, "0.3.1", capText("neighbor")}, capRecord{lldpRemChassisID, "0.4.2", capText("other")},
		capRecord{lldpLocPortID, "3", capText("xe-1/1/1")}, capRecord{ifName, "14", capText("xe-1/1/1")})
	s, err := c.Neighbors(t.Context())
	if err != nil || len(s.Data) != 2 || s.Data[0].Interface.Value != 14 || s.Data[0].Inferred || !s.Data[1].Inferred || s.Data[1].Interface.Value != 4 {
		t.Fatal(s, err)
	}
	records := []capRecord{
		{lldpV2RemChassisID, "0.7.2.1", capText("nearest")}, {lldpV2RemChassisID, "0.7.3.1", capText("other")},
		{lldpV2DestMACAddress, "2", capBytes(1, 128, 194, 0, 0, 14)},
		{lldpV2DestMACAddress, "3", capBytes(1, 128, 194, 0, 0, 3)},
		{lldpV2RemManAddrIfSubtype, "0.7.2.1.1.4.192.0.2.10", capUint(2)},
	}
	c = capClient(t, "", nil, records...)
	s, err = c.Neighbors(t.Context())
	if err != nil || len(s.Data) != 2 || s.Data[0].Remote.Agent != 2 || !s.Data[0].NearestBridge.Value ||
		s.Data[1].NearestBridge.State != Present || s.Data[1].NearestBridge.Value || s.Data[0].Interface.Value != 7 || len(s.Data[0].ManagementAddresses) != 1 {
		t.Fatal(s, err)
	}
	c = capClient(t, "", map[Symbol]Completion{lldpV2DestMACAddress: Partial}, records...)
	s, err = c.Neighbors(t.Context())
	if !errors.Is(err, ErrIncomplete) || len(s.Data) != 2 || s.Data[0].NearestBridge.State != Unknown {
		t.Fatal(s, err)
	}
	c = capClient(t, "", map[Symbol]Completion{lldpRemChassisID: Partial}, records...)
	s, err = c.Neighbors(t.Context())
	if !errors.Is(err, ErrIncomplete) || len(s.Data) != 0 {
		t.Fatal(s, err)
	}
}

func TestCapabilityAddresses(t *testing.T) {
	const addr = "1.4.192.0.2.9"
	c := capClient(t, "", nil,
		capRecord{ipAddressIfIndex, addr, capUint(2)}, capRecord{ipAddressType, addr, capUint(1)},
		capRecord{ipAddressPrefix, addr, Value{Kind: ObjectID, OID: "1.3.6.1.2.1.4.32.1.5.2.1.4.192.0.2.0.24"}},
		capRecord{ipAddressIfIndex, "4.20.254.128.0.0.0.0.0.0.0.0.0.0.0.0.0.1.0.0.0.5", capUint(5)},
		capRecord{ipNetToPhysicalPhysAddress, "2.1.4.192.0.2.1", capBytes(1, 2, 3, 4, 5, 6)},
		capRecord{ipNetToPhysicalPhysAddress, "3.1.192.0.2.1", capBytes(6, 5, 4, 3, 2, 1)},
		capRecord{ipNetToPhysicalPhysAddress, "3.2.16.32.1.13.184.0.0.0.0.0.0.0.0.0.0.0.3", capBytes()})
	addresses, err := c.Addresses(t.Context())
	if err != nil || len(addresses.Data) != 2 || addresses.Data[0].Prefix.Value.String() != "192.0.2.0/24" || addresses.Data[1].Zone != 5 || addresses.Data[1].Address.String() != "fe80::1" {
		t.Fatal(addresses, err)
	}
	bindings, err := c.Bindings(t.Context())
	if err != nil || len(bindings.Data) != 3 || bindings.Data[0].Address != bindings.Data[1].Address || bindings.Data[0].Interface == bindings.Data[1].Interface || bindings.Data[2].PhysicalAddress.State != Present {
		t.Fatal(bindings, err)
	}
	c = capClient(t, "", nil,
		capRecord{ipAddressIfIndex, addr, capUint(2)}, capRecord{ipAddressIfIndex, "1.4.1.2.3", capUint(3)},
		capRecord{ipAddressPrefix, addr, Value{Kind: ObjectID, OID: "1.3.6.1.2.1.4.32.1.5.10.1.4.192.0.2.0.24"}})
	addresses, err = c.Addresses(t.Context())
	if !errors.Is(err, ErrMalformed) || len(addresses.Data) != 1 || addresses.Data[0].Prefix.State != Invalid {
		t.Fatal(addresses, err)
	}
}

func TestCapabilityRoutes(t *testing.T) {
	c := capClient(t, "", nil,
		capRecord{inetCidrRouteIfIndex, "1.4.192.0.2.0.24.2.0.0.1.4.198.51.100.5", capUint(5)},
		capRecord{inetCidrRouteIfIndex, "1.4.192.0.2.0.24.2.0.0.1.4.198.51.100.6", capUint(6)},
		capRecord{inetCidrRouteProto, "1.4.192.0.2.0.24.2.0.0.1.4.198.51.100.6", capUint(13)},
		capRecord{inetCidrRouteIfIndex, "1.4.0.0.0.0.0.2.0.0.0.0", capUint(0)})
	s, err := c.Routes(t.Context())
	if err != nil || len(s.Data) != 3 || s.Data[0].NextHop.State != Absent || s.Data[1].Destination != s.Data[2].Destination || s.Data[1].NextHop.Value == s.Data[2].NextHop.Value || s.Data[2].Protocol.Value != 13 {
		t.Fatal(s, err)
	}
}

func TestCapabilityLegacyIP(t *testing.T) {
	c := capClient(t, "", nil,
		capRecord{ipAdEntIfIndex, "192.0.2.1", capUint(5)}, capRecord{ipAdEntNetMask, "192.0.2.1", capBytes(255, 255, 255, 0)},
		capRecord{ipNetToMediaPhysAddress, "5.192.0.2.8", capBytes(1, 2, 3, 4, 5, 6)},
		capRecord{ipRouteIfIndex, "0.0.0.0", capUint(5)}, capRecord{ipRouteMask, "0.0.0.0", capBytes(0, 0, 0, 0)}, capRecord{ipRouteNextHop, "0.0.0.0", capBytes(192, 0, 2, 8)})
	addresses, err := c.Addresses(t.Context())
	if err != nil || len(addresses.Data) != 1 || addresses.Data[0].Prefix.Value != netip.MustParsePrefix("192.0.2.0/24") {
		t.Fatal(addresses, err)
	}
	bindings, err := c.Bindings(t.Context())
	if err != nil || len(bindings.Data) != 1 || bindings.Data[0].Address.String() != "192.0.2.8" {
		t.Fatal(bindings, err)
	}
	routes, err := c.Routes(t.Context())
	if err != nil || len(routes.Data) != 1 || routes.Data[0].Destination.Value.Bits() != 0 || routes.Data[0].NextHop.Value != bindings.Data[0].Address {
		t.Fatal(routes, err)
	}
}

func TestCapabilityVRFs(t *testing.T) {
	c := capClient(t, "", nil,
		capRecord{mplsL3VpnVRFOperStatus, "0", capUint(1)},
		capRecord{mplsL3VpnVRFOperStatus, "4.98.108.117.101", capUint(2)},
		capRecord{mplsL3VpnVRFRD, "4.98.108.117.101", capText("12:34")},
		capRecord{mplsL3VpnVRFRT, "4.98.108.117.101.1.3", capText("import-export")},
		capRecord{mplsL3VpnVRFRT, "4.98.108.117.101.2.1", capText("import-export")},
		capRecord{mplsL3VpnVRFOperStatus, "114.101.100", capUint(1)},
		capRecord{mplsL3VpnVRFOperStatus, "114.101.100.50", capUint(1)},
		capRecord{mplsL3VpnIfConfRowStatus, "114.101.100.50.0.0.0.22", capUint(1)})
	s, err := c.Instances(t.Context())
	if err != nil || len(s.Data) != 4 || !s.Data[0].Default || string(s.Data[1].RD.Value) != "12:34" || len(s.Data[1].ImportTargets) != 1 || len(s.Data[1].ExportTargets) != 1 || len(s.Data[2].Interfaces) != 0 || !slices.Equal(s.Data[3].Interfaces, []IfIndex{22}) {
		t.Fatal(s, err)
	}
	c = capClient(t, "layer3.nexus", nil, capRecord{cContextMappingVRFName, "1.97", capText("")}, capRecord{cContextMappingVRFName, "2.97.98", capText("blue")})
	s, err = c.Instances(t.Context())
	if err != nil || len(s.Data) != 2 || !s.Data[1].Default || s.Data[0].Name != "blue" {
		t.Fatal(s, err)
	}
}

func TestClient_ConcurrentContexts(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		scope  string
		value  byte
		prefix string
	}{
		{"red", 3, "192.0.2.0/24"}, {"blue", 5, "192.0.2.0/25"},
	} {
		t.Run(tc.scope, func(t *testing.T) {
			t.Parallel()
			mask := byte(0)
			if tc.scope == "blue" {
				mask = 128
			}
			c := capClient(t, "", nil,
				capRecord{ipAdEntIfIndex, "192.0.2.1", capUint(2)}, capRecord{ipAdEntNetMask, "192.0.2.1", capBytes(255, 255, 255, mask)},
				capRecord{ipNetToPhysicalPhysAddress, "2.1.4.192.0.2.11", capBytes(0, 1, 2, 3, 4, tc.value)},
				capRecord{ipRouteIfIndex, "192.0.2.0", capUint(2)}, capRecord{ipRouteMask, "192.0.2.0", capBytes(255, 255, 255, mask)},
				capRecord{mplsL3VpnVRFOperStatus, "0", capUint(1)})
			c.scope = tc.scope
			for range 4 {
				addrs, err := c.Addresses(t.Context())
				if err != nil || len(addrs.Data) != 1 || addrs.Data[0].Scope != tc.scope || addrs.Data[0].Prefix.Value.String() != tc.prefix {
					t.Fatal(addrs, err)
				}
				bindings, err := c.Bindings(t.Context())
				if err != nil || len(bindings.Data) != 1 || bindings.Data[0].Scope != tc.scope || bindings.Data[0].PhysicalAddress.Value[5] != tc.value {
					t.Fatal(bindings, err)
				}
				bindings.Data[0].PhysicalAddress.Value[5] = 0
				routes, err := c.Routes(t.Context())
				if err != nil || len(routes.Data) != 1 || routes.Data[0].Scope != tc.scope || routes.Data[0].Destination.Value.String() != tc.prefix {
					t.Fatal(routes, err)
				}
				vrfs, err := c.Instances(t.Context())
				if err != nil || len(vrfs.Data) != 1 || vrfs.Data[0].Scope != tc.scope {
					t.Fatal(vrfs, err)
				}
			}
		})
	}
}

func TestCapabilityVRFVendorPrecedence(t *testing.T) {
	c := capClient(t, "layer3.cisco", nil,
		capRecord{cvVRFName, "2", capText("blue")},
		capRecord{cvVRFName, "3", capText("red")},
		capRecord{cvVRFInterfaceRowStatus, "2.10", capUint(1)},
		capRecord{cvVRFInterfaceRowStatus, "2.11", capUint(2)},
		capRecord{cvVRFInterfaceRowStatus, "2.12", capUint(1)},
		capRecord{mplsL3VpnIfConfRowStatus, "3.114.101.100.12", capUint(1)})
	s, err := c.Instances(t.Context())
	if err != nil || len(s.Data) != 3 || !s.Data[1].Default || s.Data[0].Source != cvVRFName ||
		!slices.Equal(s.Data[0].Interfaces, []IfIndex{10}) || !slices.Equal(s.Data[2].Interfaces, []IfIndex{12}) {
		t.Fatal(s, err)
	}
	c = capClient(t, "layer3.nexus", nil, capRecord{cContextMappingVRFName, "1.97", capText("blue")},
		capRecord{cContextMappingVRFName, "2.97.98", capText("blue")})
	s, err = c.Instances(t.Context())
	if err != nil || len(s.Data) != 2 || !slices.Equal(s.Data[0].ContextNames, []string{"a", "ab"}) {
		t.Fatal(s, err)
	}
	c = capClient(t, "layer3.nexus", nil, capRecord{cContextMappingVRFName, "1.97", capText("blue")},
		capRecord{mplsL3VpnVRFDescription, "3.114.101.100", capText("red vrf")})
	s, err = c.Instances(t.Context())
	if err != nil || len(s.Data) != 2 || !s.Data[0].Default || s.Data[1].Name != "red" || s.Data[1].Source != mplsL3VpnVRFDescription {
		t.Fatal(s, err)
	}
	c = capClient(t, "layer3.cisco", map[Symbol]Completion{mplsL3VpnVRFOperStatus: Partial},
		capRecord{cvVRFName, "2", capText("blue")})
	s, err = c.Instances(t.Context())
	if !errors.Is(err, ErrIncomplete) || len(s.Data) != 0 {
		t.Fatal(s, err)
	}
}
