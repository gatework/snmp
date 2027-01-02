package driver

import (
	"errors"
	"slices"
	"testing"

	"github.com/gatework/snmp/internal/switching"
)

const platformMAC Index = "2.0.0.0.0.1"

func TestForwardingSONiC(t *testing.T) {
	t.Parallel()
	const k = "1." + platformMAC
	f := newSwitchFixture(t, "layer3.sonic", dot1dBasePortIfIndex, qBridgeStatus, dot1qVLANFdbID)
	f.put(t, qBridgeFDB, k, capUint(25))
	f.put(t, ifDescr, "25", capText("Eth1/25"))
	got, err := f.client(t).Forwarding(t.Context())
	if err != nil || len(got.Data) != 1 || got.Data[0].Interface.Value != 25 {
		t.Fatal(got, err)
	}
	f.put(t, dot1dBasePortIfIndex, "24", capUint(25))
	f.put(t, dot1dBasePortIfIndex, "25", capUint(26))
	got, err = f.client(t).Forwarding(t.Context())
	if err != nil || len(got.Data) != 1 || got.Data[0].Interface.Value != 25 || got.Data[0].Port.Value != 24 || got.Data[0].RawPort.Value != 25 {
		t.Fatal(got, err)
	}
	f.put(t, dot1dBasePortIfIndex, "26", capUint(25))
	got, err = f.client(t).Forwarding(t.Context())
	if !errors.Is(err, ErrMalformed) || got.Data[0].Port.State == Present {
		t.Fatal(got, err)
	}
}

func TestForwardingVOSS(t *testing.T) {
	t.Parallel()
	for _, dp := range []uint64{193, 536870912} {
		f := newSwitchFixture(t, "layer3.voss", qBridgeStatus, dot1qVLANFdbID)
		f.put(t, qBridgeFDB, "10."+platformMAC, capUint(6144))
		f.put(t, dot1dBasePortIfIndex, "193", capUint(193))
		f.put(t, rapidIndex, "1", capUint(6144))
		f.put(t, rapidDP, "1", capUint(dp))
		f.put(t, rapidPorts, "1", capBytes(append(make([]byte, 24), 0xc0)...))
		got, err := f.client(t).Forwarding(t.Context())
		if err != nil || len(got.Data) != 1 || got.Data[0].Aggregate.Value != 6144 || got.Data[0].Interface.Value != 6144 || (got.Data[0].DesignatedMember.State == Present) != (dp == 193) {
			t.Fatal(got, err)
		}
	}
}

func TestForwardingExtreme(t *testing.T) {
	t.Parallel()
	f := newSwitchFixture(t, "layer3.extreme", qBridgeFDB, bridgeStatus)
	f.put(t, bridgeFDB, platformMAC, capUint(1))
	f.put(t, dot1dBasePortIfIndex, "1", capUint(1001))
	f.put(t, dot1dBasePortIfIndex, "2", capUint(1002))
	for i, v := range []uint64{11, 21, 91} {
		idx := numberKey(uint32(1000007 + i))
		f.put(t, extremeVLANID, idx, capUint(v))
		key := platformMAC + "." + idx
		f.put(t, extremeEXOSFDB, key, capUint([]uint64{1001, 1001, 1002}[i]))
		f.put(t, extremeEXOSStatus, key, capUint([]uint64{3, 3, 5}[i]))
	}
	got, err := f.client(t).Forwarding(t.Context())
	if err != nil || len(got.Data) != 3 || got.Data[2].Key.ID.State != Absent || got.Data[2].Port.Value != 2 || got.Data[2].Status.Value != switching.FDBManagement || !got.Data[2].VLANs.Contains(91) {
		t.Fatal(got, err)
	}
	f.tables[switchRoot(t, extremeEXOSFDB)] = Partial
	got, err = f.client(t).Forwarding(t.Context())
	if !errors.Is(err, ErrIncomplete) || len(got.Data) != 3 || got.Data[0].Source != extremeEXOSFDB {
		t.Fatal(got, err)
	}
}

func TestFoundryPrimaryMember(t *testing.T) {
	t.Parallel()
	f := lagFixture(t, "layer3.foundry")
	f.put(t, foundryPort, "3", capUint(103))
	f.put(t, foundryPort, "4", capUint(104))
	f.put(t, foundryTrunk, "3", capBytes(0, 3, 0, 4))
	got, err := f.client(t).LinkGroups(t.Context())
	if err != nil || len(got.Data) != 1 || !slices.Equal(got.Data[0].Members, []IfIndex{103, 104}) {
		t.Fatal(got, err)
	}
}

func TestForwardingBridgeZero(t *testing.T) {
	t.Parallel()
	f := newSwitchFixture(t, "layer3.sonic", qBridgeStatus, dot1qVLANFdbID)
	f.put(t, qBridgeFDB, "1."+platformMAC, capUint(1))
	f.put(t, qBridgeFDB, "1.2.0.0.0.0.2", capUint(0))
	f.put(t, dot1dBasePortIfIndex, "0", capUint(1))
	f.put(t, ifDescr, "1", capText("Eth1/1"))
	f.put(t, dot1qPvid, "0", capUint(220))
	got, err := f.client(t).Forwarding(t.Context())
	if err != nil || len(got.Data) != 2 || got.Data[0].Port != (Field[BridgePort]{State: Present}) || got.Data[0].Interface.Value != 1 || got.Data[1].Port.State != Absent || got.Data[1].Interface.State != Absent {
		t.Fatal(got, err)
	}
	p, err := f.client(t).PVID(t.Context(), 1)
	if err != nil || p.Data.PVID.Value != 220 || p.Data.Index != "0" {
		t.Fatal(p, err)
	}
	f.tables[switchRoot(t, dot1dBasePortIfIndex)] = Partial
	got, err = f.client(t).Forwarding(t.Context())
	if !errors.Is(err, ErrIncomplete) || got.Data[0].Port.State == Present {
		t.Fatal(got, err)
	}
}

func TestForwardingExtremeFallback(t *testing.T) {
	t.Parallel()
	f := newSwitchFixture(t, "layer3.extreme", qBridgeFDB, extremeEXOSFDB, bridgeFDB, extremeLegacyStatus)
	f.put(t, dot1dBasePortIfIndex, "3", capUint(1003))
	f.put(t, extremeVLANID, "1000008", capUint(21))
	f.put(t, extremeLegacyFDB, "1000008.1", capUint(1003))
	f.put(t, extremeLegacyMAC, "1000008.1", capBytes(2, 0, 0, 0, 0, 1))
	f.tables[switchRoot(t, extremeEXOSFDB)] = Unsupported
	got, err := f.client(t).Forwarding(t.Context())
	if err != nil || len(got.Data) != 1 || got.Data[0].Source != extremeLegacyFDB || got.Data[0].Key.MAC != [6]byte{2, 0, 0, 0, 0, 1} || got.Data[0].Port.Value != 3 {
		t.Fatal(got, err)
	}
	f.put(t, bridgeFDB, platformMAC, capUint(3))
	f.put(t, bridgeStatus, platformMAC, capUint(3))
	got, err = f.client(t).Forwarding(t.Context())
	if err != nil || len(got.Data) != 1 || got.Data[0].Source != bridgeFDB {
		t.Fatal(got, err)
	}
	f.tables[switchRoot(t, extremeEXOSFDB)] = Partial
	got, err = f.client(t).Forwarding(t.Context())
	if !errors.Is(err, ErrIncomplete) || len(got.Data) != 0 {
		t.Fatal(got, err)
	}
	f.put(t, qBridgeFDB, "2."+platformMAC, capUint(3))
	f.put(t, qBridgeStatus, "2."+platformMAC, capUint(3))
	f.put(t, dot1qVLANFdbID, "0.21", capUint(2))
	got, err = f.client(t).Forwarding(t.Context())
	if err != nil || len(got.Data) != 1 || got.Data[0].Source != qBridgeFDB || !got.Data[0].VLANs.Contains(21) {
		t.Fatal(got, err)
	}
}

func TestForwardingVOSSInterruptedMembership(t *testing.T) {
	t.Parallel()
	f := newSwitchFixture(t, "layer3.voss", qBridgeStatus, dot1qVLANFdbID)
	f.put(t, qBridgeFDB, "10."+platformMAC, capUint(6144))
	f.put(t, dot1dBasePortIfIndex, "1", capUint(5))
	f.put(t, rapidIndex, "1", capUint(6144))
	f.put(t, rapidDP, "1", capUint(5))
	f.put(t, rapidPorts, "1", capBytes(4))
	f.tables[switchRoot(t, rapidPorts)] = Partial
	got, err := f.client(t).Forwarding(t.Context())
	if !errors.Is(err, ErrIncomplete) || len(got.Data) != 1 || got.Data[0].Aggregate.Value != 6144 || got.Data[0].DesignatedMember.State != Unknown || got.Data[0].Port.State == Present {
		t.Fatal(got, err)
	}
}

func TestForwardingSONiCNeedsIdentity(t *testing.T) {
	t.Parallel()
	f := newSwitchFixture(t, "layer3.sonic", dot1dBasePortIfIndex, qBridgeStatus, dot1qVLANFdbID)
	f.put(t, qBridgeFDB, "1."+platformMAC, capUint(25))
	f.put(t, ifDescr, "25", capBytes(make([]byte, 256)...))
	got, err := f.client(t).Forwarding(t.Context())
	if !errors.Is(err, ErrMalformed) || len(got.Data) != 1 || got.Data[0].RawPort.Value != 25 || got.Data[0].Interface.State == Present || got.Data[0].Port.State == Present {
		t.Fatal(got, err)
	}
}

func TestVOSSInterruptedIndexDoesNotResolveBridgeAlias(t *testing.T) {
	t.Parallel()
	f := newSwitchFixture(t, "layer3.voss", qBridgeStatus, dot1qVLANFdbID)
	f.put(t, qBridgeFDB, "10."+platformMAC, capUint(6144))
	f.put(t, dot1dBasePortIfIndex, "6144", capUint(5))
	f.tables[switchRoot(t, rapidIndex)] = Partial
	got, err := f.client(t).Forwarding(t.Context())
	if !errors.Is(err, ErrIncomplete) || len(got.Data) != 1 || got.Data[0].RawPort.Value != 6144 || got.Data[0].Interface.State != Unknown || got.Data[0].Port.State != Unknown {
		t.Fatal(got, err)
	}
}
