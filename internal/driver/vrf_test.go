package driver

import (
	"errors"
	"slices"
	"testing"

	"github.com/gatework/snmp/internal/capability"
)

const (
	vrfRed   Index = "3.114.101.100"
	vrfBlue  Index = "4.98.108.117.101"
	vrfLocal Index = "254.128.0.0.0.0.0.0.0.0.0.0.0.0.0.1"
	vrfIP4   Index = "1.4.192.0.2.1"
)

func vrfClient(t *testing.T, class, scope string, status map[Symbol]Completion, rows ...capRecord) *Client {
	t.Helper()
	cols := make(map[OID]Completion)
	roots := make(map[Symbol]OID)
	for _, o := range fixtureObjects() {
		roots[o.Symbol] = o.OID
	}

	roots[ifName] = "1.3.6.1.2.1.31.1.1.1.1"
	for s, oid := range roots {
		cols[oid] = Complete
		if st, ok := status[s]; ok {
			cols[oid] = st
		}
	}
	records := []VarBind{{OID: "1.3.6.1.2.1.10.166.11.1.1.1.0", Value: capUint(2)}}
	for _, row := range rows {
		root := roots[row.symbol]
		if root == "" {
			t.Fatalf("unknown column %s", row.symbol)
		}
		records = append(records, VarBind{OID: root + "." + OID(row.index), Value: row.value})
	}
	c := observedClient(t, records, cols)
	c.profile.Store(&Profile{Driver: class})
	c.scope = scope
	return c
}

func vrfGoldenRows() []capRecord {
	rows := []capRecord{
		{mplsL3VpnVRFOperStatus, vrfRed, capUint(1)}, {mplsL3VpnVRFOperStatus, vrfBlue, capUint(2)},
		{mplsL3VpnVRFRD, vrfRed, capText("100:77")}, {mplsL3VpnVRFRD, vrfBlue, capText("0:0")}, {mplsL3VpnVRFDescription, vrfRed, capText("production")},
		{mplsL3VpnIfConfRowStatus, vrfRed + ".4", capUint(1)}, {mplsL3VpnIfConfRowStatus, vrfRed + ".7", capUint(1)},
		{mplsL3VpnIfConfRowStatus, vrfRed + ".8", capUint(2)}, {mplsL3VpnIfConfRowStatus, vrfBlue + ".6", capUint(1)},
		{mplsL3VpnVRFRT, vrfRed + ".1.3", capText("120:7")}, {mplsL3VpnVRFRT, vrfRed + ".2.1", capText("120:7")},
		{ipAddressIfIndex, vrfIP4, capUint(4)}, {ipAddressIfIndex, "2.16." + vrfLocal, capUint(4)}, {ipAddressIfIndex, "1.4.198.51.100.1", capUint(6)},
		{ipAddressType, vrfIP4, capUint(1)}, {ipAddressType, "2.16." + vrfLocal, capUint(2)}, {ipAddressType, "1.4.198.51.100.1", capUint(1)},
		{ipAddressPrefix, vrfIP4, Value{Kind: ObjectID, OID: "1.3.6.1.2.1.4.32.1.5.4.1.4.192.0.2.0.24"}},
		{ipAddressPrefix, "2.16." + vrfLocal, Value{Kind: ObjectID, OID: "0.0"}},
		{ifPhysAddress, "4", capBytes(0, 17, 34, 51, 68, 85)},
		{ipNetToMediaPhysAddress, "4.192.0.2.1", capBytes(0, 17, 17, 17, 17, 17)},
		{ipNetToMediaPhysAddress, "4.192.0.2.2", capBytes(0, 17, 17, 17, 17, 18)},
		{ipNetToMediaPhysAddress, "4.192.0.2.3", capBytes(0, 17, 34, 51, 68, 85)},
		{ipNetToMediaPhysAddress, "4.192.0.2.4", capBytes(255, 255, 255, 255, 255, 255)},
		{ipNetToMediaPhysAddress, "4.192.0.2.5", capBytes(0, 0, 0, 0, 0, 0)},
		{ipNetToMediaPhysAddress, "6.192.0.2.6", capBytes(0, 17, 17, 17, 17, 22)},
		{ipNetToPhysicalPhysAddress, "4.2.16." + vrfLocal, capBytes(0, 17, 17, 17, 17, 23)},
		{ipNetToPhysicalPhysAddress, "7.2.16." + vrfLocal, capBytes(0, 17, 17, 17, 17, 23)},
	}
	for _, dest := range []Index{"192.0.2.0.24", "203.0.113.0.24", "127.0.0.0.8", "198.51.100.10.32"} {
		k := vrfRed + ".1.4." + dest + ".2.0.0.0.0"
		rows = append(rows, capRecord{vrfMPLSRouteIf, k, capUint(4)}, capRecord{vrfMPLSRouteProto, k, capUint(2)})
	}
	return rows
}

func TestVRFNexus(t *testing.T) {
	records := []capRecord{
		{cContextMappingVRFName, "5.109.115.116.45.50", capText("")},
		{cContextMappingVRFName, vrfBlue, capText("red")},
		{cContextMappingVRFName, "1.97", capText("red")},
		{ipAddressIfIndex, vrfIP4, capUint(4)}, {ipAddressType, vrfIP4, capUint(1)},
		{ipNetToPhysicalPhysAddress, "4.2.16." + vrfLocal, capBytes(1, 2, 3, 4, 5, 6)},
		{ipNetToPhysicalPhysAddress, "7.2.16." + vrfLocal, capBytes(1, 2, 3, 4, 5, 6)},
	}
	c := vrfClient(t, "layer3.nexus", "", nil, records...)
	list, _, err := c.VRFSnapshot(t.Context(), nil)
	if err != nil || len(list.Data) != 2 || len(list.Data[0].ContextNames) > 0 || list.Data[1].ContextNames[0] != "a" {
		t.Fatal(list, err)
	}
	c = vrfClient(t, "layer3.nexus", "blue", nil, records...)
	if data, e := c.VRFAddresses(t.Context(), "blue", nil); !errors.Is(e, ErrUnsupported) || data.Data != nil {
		t.Fatal(data, e)
	}
	c = vrfClient(t, "layer3.nexus", "a", nil, records...)
	peers, e := c.VRFNeighbors(t.Context(), "red", nil)
	if e != nil || len(peers.Data) != 1 || peers.Data[0].Interface != 4 || peers.Data[0].Scope != "a" {
		t.Fatal(peers, e)
	}
	if _, _, err = c.VRFSnapshot(t.Context(), nil); !errors.Is(err, ErrUnsupported) {
		t.Fatal(err)
	}
	m, e := c.VRFInterfaces(t.Context())
	if e != nil || len(m.Data) != 1 || m.Data[4] != "red" {
		t.Fatal(m, e)
	}
}

func TestVRFJuniperLeaks(t *testing.T) {
	c := vrfClient(t, "layer3.juniper", "", nil, capRecord{vrfVacmName, vrfRed, capText("red")}, capRecord{vrfVacmName, vrfBlue, capText("blue")}, capRecord{vrfJnxVpn, "3." + vrfBlue, capUint(1)},
		capRecord{ipAdEntIfIndex, "192.0.2.1", capUint(4)}, capRecord{ipAdEntIfIndex, "192.0.2.2", capUint(5)})
	if data, e := c.VRFAddresses(t.Context(), "default", nil); !errors.Is(e, ErrIncomplete) || data.Data != nil {
		t.Fatal(data, e)
	}
	ports := map[string][]IfIndex{"red": {4}}
	if data, e := c.VRFAddresses(t.Context(), "default", ports); e != nil || len(data.Data) != 1 || data.Data[0].Interface.Value != 5 {
		t.Fatal(data, e)
	}
}

func TestVRFIncompleteOwnership(t *testing.T) {
	c := vrfClient(t, "layer3", "", map[Symbol]Completion{mplsL3VpnIfConfRowStatus: Partial}, vrfGoldenRows()...)
	for _, name := range []string{"default", "red"} {
		neighbors, err := c.VRFNeighbors(t.Context(), name, nil)
		if !errors.Is(err, ErrIncomplete) || neighbors.Completion != Partial || len(neighbors.Data) > 0 {
			t.Fatal(neighbors, err)
		}
	}
}

func TestVRFVendorColumns(t *testing.T) {
	h := vrfClient(t, "layer3.h3c", "", nil, capRecord{vrfH3CMask, "4." + vrfIP4, capBytes(255, 255, 255, 0)}, capRecord{vrfIPv6Prefix, "4." + vrfLocal, capUint(64)}, capRecord{vrfIPv6MAC, "5." + vrfLocal, capBytes(1, 2, 3, 4, 5, 6)})
	rows, e := h.VRFAddresses(t.Context(), "default", nil)
	if e != nil || len(rows.Data) != 2 || rows.Data[0].Prefix.Value.String() != "192.0.2.0/24" {
		t.Fatal(rows, e)
	}
	peers, e := h.VRFNeighbors(t.Context(), "default", nil)
	if e != nil || len(peers.Data) != 1 || peers.Data[0].Interface != 5 {
		t.Fatal(peers, e)
	}
	const route = "1.192.0.2.0.24.0.1.192.0.2.1"
	c := vrfClient(t, "layer3.voss", "mgmt42", nil, capRecord{vrfRCName, "42", capText("red")}, capRecord{vrfRCContext, "42", capText("mgmt42")},
		capRecord{ipAdEntIfIndex, "192.0.2.1", capUint(8)}, capRecord{ipAdEntNetMask, "192.0.2.1", capBytes(255, 255, 255, 0)},
		capRecord{inetCidrRouteProto, route, capUint(2)}, capRecord{inetCidrRouteIfIndex, route, capUint(7)})
	data, e := c.VRFSubnets(t.Context(), "red", nil)
	if e != nil || len(data.Data) != 1 || !slices.Equal(data.Data[0].Sources, []string{"address", "route"}) || data.Data[0].Interface.Value != 8 ||
		!slices.Equal(data.Data[0].Interfaces, []IfIndex{7, 8}) {
		t.Fatal(data, e)
	}
}

func TestVRFIndexShapes(t *testing.T) {
	for _, bad := range [][]uint32{nil, {1, 4}, {1, 4, 0, 0, 0, 0, 0, 4294967295, 0, 0}, {1, 4, 0, 0, 0, 0, 33, 0, 0, 0}} {
		if row, ok := parseVRFRoute(bad, true); ok {
			t.Error(row)
		}
	}
}

func TestVRFRouteEvidence(t *testing.T) {
	for _, idx := range []Index{
		"1.4.192.0.2.1.24.2.0.0.0.0",           // host bits in a network prefix
		"1.4.192.0.2.0.24.2.3.1.0.0",           // invalid policy OID
		"1.4.192.0.2.0.24.2.0.0.2.4.192.0.2.1", // IPv6 with four bytes
	} {
		arcs, ok := capability.Arcs(string(idx))
		if !ok {
			t.Fatal(idx)
		}
		if _, ok := parseVRFRoute(arcs, false); ok {
			t.Errorf("accepted invalid route %s", idx)
		}
	}
	const bad = vrfRed + ".1.4.198.51.100.1.24.2.0.0.0.0"
	rows := append(vrfGoldenRows(), capRecord{vrfMPLSRouteProto, bad, capUint(2)}, capRecord{vrfMPLSRouteIf, bad, capUint(4)})
	c := vrfClient(t, "layer3.cisco", "", nil, rows...)
	nets, err := c.VRFSubnets(t.Context(), "red", nil)
	if !errors.Is(err, ErrMalformed) || !errors.Is(err, ErrIncomplete) || nets.Completion != Partial ||
		len(nets.Data) != 2 || nets.Data[0].Prefix.String() != "192.0.2.0/24" || nets.Data[1].Prefix.String() != "203.0.113.0/24" {
		t.Fatal(nets, err)
	}
}

func TestVRFRejectsInvalidFallbackNamesBeforeReading(t *testing.T) {
	r := new(overlayReader) // Walking would panic and a scalar read is observable.
	c, err := New(r)
	if err != nil {
		t.Fatal(err)
	}
	c.profile.Store(&Profile{Driver: "layer3.extreme"})
	if rows, _, err := c.VRFSnapshot(t.Context(), []string{"red", ""}); !errors.Is(err, ErrMalformed) || rows.Completion == Complete {
		t.Fatal(rows, err)
	}
	if _, known, err := c.VRFSnapshot(t.Context(), []string{"red\x00"}); !errors.Is(err, ErrMalformed) || known.State == Present {
		t.Fatal(known, err)
	}
	if len(r.reads) != 0 {
		t.Fatal(r.reads)
	}
}

func TestVRFSnapshotAuthority(t *testing.T) {
	c := vrfClient(t, "layer3", "", nil, vrfGoldenRows()...)
	rows, authority, err := c.VRFSnapshot(t.Context(), nil)
	if err != nil || rows.Completion != Complete || len(rows.Data) < 2 || authority.State != Present || !authority.Value {
		t.Fatal(rows, authority, err)
	}
	c = vrfClient(t, "layer3", "", map[Symbol]Completion{mplsL3VpnIfConfRowStatus: Partial}, vrfGoldenRows()...)
	rows, authority, err = c.VRFSnapshot(t.Context(), nil)
	if !errors.Is(err, ErrIncomplete) || rows.Completion != Partial || authority.State != Unknown {
		t.Fatal(rows, authority, err)
	}
}

func TestVRFContextNamesDoNotProveOwnership(t *testing.T) {
	c := vrfClient(t, "layer3.juniper", "", nil, capRecord{vrfVacmName, vrfRed, capText("red")}, capRecord{vrfVacmName, vrfBlue, capText("blue")})
	rows, authority, err := c.VRFSnapshot(t.Context(), nil)
	if err != nil || rows.Completion != Complete || len(rows.Data) != 3 || authority.State != Present || authority.Value {
		t.Fatal(rows, authority, err)
	}
}

func TestDefaultExclusions(t *testing.T) {
	c := vrfClient(t, "layer3", "", nil, capRecord{mplsL3VpnVRFOperStatus, vrfRed, capUint(1)}, capRecord{mplsL3VpnVRFOperStatus, "0", capUint(1)}, capRecord{ipAdEntIfIndex, "192.0.2.1", capUint(4)})
	ctx := t.Context()
	exclude := map[string][]IfIndex{"red": {4}}
	rows, err := c.VRFAddresses(ctx, "default", exclude)
	if err != nil || len(rows.Data) != 0 {
		t.Fatal(rows, err)
	}
	if _, err = c.VRFAddresses(ctx, "red", exclude); !errors.Is(err, ErrUnsupported) {
		t.Fatal(err)
	}
	if _, err = c.VRFAddresses(ctx, "default", map[string][]IfIndex{"green": {4}}); !errors.Is(err, ErrMalformed) {
		t.Fatal(err)
	}
}

func TestVRFUnsupportedMembership(t *testing.T) {
	ctx := t.Context()
	status := map[Symbol]Completion{mplsL3VpnIfConfRowStatus: Unsupported}
	records := []capRecord{
		{mplsL3VpnVRFOperStatus, vrfRed, capUint(1)},
		{ipAdEntIfIndex, "192.0.2.1", capUint(4)},
	}
	c := vrfClient(t, "layer3", "", status, records...)
	for _, name := range []string{"default", "red"} {
		rows, err := c.VRFAddresses(ctx, name, nil)
		if !errors.Is(err, ErrIncomplete) || rows.Completion != Partial || rows.Data != nil {
			t.Errorf("%s addresses: %+v, %v", name, rows, err)
		}
	}
	if rows, err := c.VRFNeighbors(ctx, "default", nil); !errors.Is(err, ErrIncomplete) || rows.Completion != Partial || rows.Data != nil {
		t.Errorf("neighbors: %+v, %v", rows, err)
	}
	if rows, err := c.VRFSubnets(ctx, "default", nil); !errors.Is(err, ErrIncomplete) || rows.Completion != Partial || rows.Data != nil {
		t.Errorf("subnets: %+v, %v", rows, err)
	}
	if rows, err := c.VRFInterfaces(ctx); !errors.Is(err, ErrIncomplete) || rows.Completion != Partial || rows.Data != nil {
		t.Errorf("interfaces: %+v, %v", rows, err)
	}

	// A successful walk that found no assigned interfaces is still evidence.
	c = vrfClient(t, "layer3", "", nil, records...)
	if rows, err := c.VRFAddresses(ctx, "default", nil); err != nil || rows.Completion != Complete || len(rows.Data) != 1 {
		t.Errorf("complete empty table: %+v, %v", rows, err)
	}

	records = append(records, capRecord{mplsL3VpnVRFOperStatus, vrfBlue, capUint(1)}, capRecord{ipAdEntIfIndex, "192.0.2.2", capUint(5)})
	c = vrfClient(t, "layer3", "", status, records...)
	excluded := map[string][]IfIndex{"red": {4}}
	if rows, err := c.VRFAddresses(ctx, "default", excluded); !errors.Is(err, ErrIncomplete) || rows.Data != nil {
		t.Errorf("missing blue: %+v, %v", rows, err)
	}
	excluded["blue"] = []IfIndex{}
	if rows, err := c.VRFAddresses(ctx, "default", excluded); err != nil || rows.Completion != Complete || len(rows.Data) != 1 || rows.Data[0].Interface.Value != 5 {
		t.Errorf("all instances observed: %+v, %v", rows, err)
	}
}

func TestVRFCiscoMembership(t *testing.T) {
	status := map[Symbol]Completion{mplsL3VpnIfConfRowStatus: Unsupported}
	c := vrfClient(t, "layer3.cisco", "", status,
		capRecord{cvVRFName, "1", capText("red")},
		capRecord{cvVRFInterfaceRowStatus, "1.4", capUint(1)},
		capRecord{ipAdEntIfIndex, "192.0.2.1", capUint(4)},
		capRecord{ipAdEntIfIndex, "192.0.2.2", capUint(5)})
	if rows, err := c.VRFAddresses(t.Context(), "default", nil); err != nil || rows.Completion != Complete || len(rows.Data) != 1 || rows.Data[0].Interface.Value != 5 {
		t.Fatal(rows, err)
	}
}

func TestVRFCiscoAmbiguousOwnership(t *testing.T) {
	for _, tc := range []struct {
		name string
		rows []capRecord
	}{
		{"unknown VRF", []capRecord{{cvVRFName, "1", capText("red")}}},
		{"missing list", nil},
		{"repeated name", []capRecord{{cvVRFName, "2", capText("red")}, {cvVRFName, "3", capText("red")}}},
		{"two default names", []capRecord{{cvVRFName, "1", capText("")}, {cvVRFName, "2", capText("default")}}},
		{"two owners", []capRecord{{cvVRFName, "1", capText("red")}, {cvVRFName, "2", capText("blue")}, {cvVRFInterfaceRowStatus, "1.4", capUint(1)}}},
		{"default and named", []capRecord{{cvVRFName, "1", capText("")}, {cvVRFName, "2", capText("blue")}, {cvVRFInterfaceRowStatus, "1.4", capUint(1)}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rows := slices.Concat(tc.rows, []capRecord{
				{cvVRFInterfaceRowStatus, "2.4", capUint(1)},
				{ipAdEntIfIndex, "192.0.2.1", capUint(4)},
				{ipNetToMediaPhysAddress, "4.192.0.2.2", capBytes(0, 17, 34, 51, 68, 85)},
			})
			c := vrfClient(t, "layer3.cisco", "", nil, rows...)
			ctx := t.Context()
			list, authority, err := c.VRFSnapshot(ctx, nil)
			if !errors.Is(err, ErrIncomplete) || list.Completion != Partial || authority.State == Present {
				t.Fatal(list, authority, err)
			}
			for _, vrf := range list.Data {
				if slices.Contains(vrf.Interfaces, 4) {
					t.Fatalf("ambiguous membership leaked to %s", vrf.Name)
				}
			}
			if got, err := c.VRFInterfaces(ctx); !errors.Is(err, ErrIncomplete) || got.Completion != Partial || len(got.Data) != 0 {
				t.Fatal(got, err)
			}
			for _, name := range []string{"default", "red", "blue"} {
				if got, err := c.VRFAddresses(ctx, name, nil); !errors.Is(err, ErrIncomplete) || got.Completion != Partial || len(got.Data) != 0 {
					t.Fatal(name, got, err)
				}
				if got, err := c.VRFNeighbors(ctx, name, nil); !errors.Is(err, ErrIncomplete) || got.Completion != Partial || len(got.Data) != 0 {
					t.Fatal(name, got, err)
				}
			}
		})
	}
}

func TestVRFStandardMembershipOverridesPerPort(t *testing.T) {
	c := vrfClient(t, "layer3.cisco", "", nil,
		capRecord{cvVRFName, "1", capText("red")}, capRecord{cvVRFName, "2", capText("blue")},
		capRecord{cvVRFInterfaceRowStatus, "1.4", capUint(1)},
		capRecord{cvVRFInterfaceRowStatus, "1.5", capUint(1)},
		capRecord{mplsL3VpnIfConfRowStatus, vrfRed + ".4", capUint(1)},
		capRecord{mplsL3VpnIfConfRowStatus, vrfBlue + ".5", capUint(1)})
	got, err := c.VRFInterfaces(t.Context())
	if err != nil || got.Completion != Complete || got.Data[4] != "red" || got.Data[5] != "blue" {
		t.Fatal(got, err)
	}
}

func TestVRFStandardDefaultConflict(t *testing.T) {
	for _, key := range []Index{"0.4", "7.100.101.102.97.117.108.116.4"} {
		c := vrfClient(t, "layer3", "", nil,
			capRecord{mplsL3VpnVRFOperStatus, vrfRed, capUint(1)},
			capRecord{mplsL3VpnIfConfRowStatus, vrfRed + ".4", capUint(1)},
			capRecord{mplsL3VpnIfConfRowStatus, key, capUint(1)})
		got, err := c.VRFInterfaces(t.Context())
		if !errors.Is(err, ErrIncomplete) || !errors.Is(err, ErrMalformed) || got.Completion != Partial || len(got.Data) != 0 {
			t.Error(key, got, err)
		}
	}
}
