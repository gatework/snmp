package driver

import (
	"errors"
	"slices"
	"testing"
)

func TestCapabilityVLANs(t *testing.T) {
	records := []capRecord{
		{dot1qVLANStaticName, "100", capText("standard")}, {dot1qVLANDescription, "100", capText("tp-link")},
		{hh3cdot1qVLANName, "100", capText("private")}, {hh3cdot1qVLANName, "200", capText("unlisted")},
		{vtpVLANName, "9.100", capText("domain 9")}, {vtpVLANName, "8.100", capText("domain 8")},
		{dot1qVLANFdbID, "0.100", capUint(7)}, {dot1qVLANStatus, "0.100", capUint(2)},
	}
	for _, tc := range []struct {
		class, want string
		sym         Symbol
		count       int
	}{
		{"", "standard", dot1qVLANFdbID, 1},
		{"layer2.tplink", "tp-link", dot1qVLANDescription, 1},
		{"layer3.h3c", "private", hh3cdot1qVLANName, 1},
		{"layer3.nexus", "domain 8", vtpVLANName, 2},
	} {
		t.Run(tc.class, func(t *testing.T) {
			c := capClient(t, tc.class, nil, records...)
			s, err := c.VLANs(t.Context())
			if err != nil || len(s.Data) != tc.count || s.Data[0].Name.Value != tc.want || s.Data[0].Source != tc.sym {
				t.Fatal(s, err)
			}
		})
	}
}

func TestCapabilityMemberships(t *testing.T) {
	records := []capRecord{
		{dot1qVLANCurrentEgressPorts, "0.100", capBytes(0x81, 0x80)},
		{dot1qVLANCurrentUntaggedPorts, "0.100", capBytes(0x01, 0x80)},
		{dot1dBasePortIfIndex, "1", capUint(20)}, {dot1dBasePortIfIndex, "8", capUint(42)},
		{dot1dBasePortIfIndex, "9", capUint(43)}, {dot1qPvid, "8", capUint(200)},
	}
	c := capClient(t, "", nil, records...)
	s, err := c.Memberships(t.Context())
	if err != nil || len(s.Data) != 3 || s.Data[0].Untagged.Value || !s.Data[1].Untagged.Value || s.Data[1].Interface.Value != 42 || s.Data[1].PVID.Value != 200 || s.Data[2].Port != 9 || s.Data[2].PVID.State != Absent {
		t.Fatal(s, err)
	}
	c = capClient(t, "", map[Symbol]Completion{dot1qVLANCurrentUntaggedPorts: Partial}, records[:1]...)
	s, err = c.Memberships(t.Context())
	if !errors.Is(err, ErrIncomplete) || s.Completion != Partial || len(s.Data) != 3 || s.Data[0].Untagged.State != Unknown || s.Data[0].Interface.State != Absent {
		t.Fatal(s, err)
	}
	c = capClient(t, "", map[Symbol]Completion{dot1qVLANCurrentEgressPorts: Unsupported},
		capRecord{dot1qVLANStaticEgressPorts, "88", capBytes(128)}, capRecord{dot1qVLANStaticUntaggedPorts, "88", capBytes(0)},
		capRecord{dot1dBasePortIfIndex, "1", capUint(12)})
	s, err = c.Memberships(t.Context())
	if err != nil || len(s.Data) != 1 || s.Data[0].Source != dot1qVLANStaticEgressPorts || s.Data[0].TimeMark.State != Unknown {
		t.Fatal(s, err)
	}
}

func TestCapabilityLinkGroups(t *testing.T) {
	c := capClient(t, "", nil,
		capRecord{ifStackStatus, "4.7", capUint(1)}, capRecord{ifStackStatus, "4.3", capUint(1)},
		capRecord{ifStackStatus, "4.5", capUint(2)}, capRecord{ifStackStatus, "4.0", capUint(1)},
		capRecord{ifStackStatus, "9.7", capUint(1)}, capRecord{ifType, "4", capUint(161)}, capRecord{ifType, "9", capUint(6)})
	s, err := c.LinkGroups(t.Context())
	if err != nil || len(s.Data) != 1 || s.Data[0].Interface != 4 || !slices.Equal(s.Data[0].Members, []IfIndex{3, 7}) {
		t.Fatal(s, err)
	}
	c = capClient(t, "", nil, capRecord{dot3adAggPortAttachedAggID, "12", capUint(90)}, capRecord{dot3adAggPortAttachedAggID, "13", capUint(0)})
	s, err = c.LinkGroups(t.Context())
	if err != nil || len(s.Data) != 1 || s.Data[0].Interface != 90 || s.Data[0].Members[0] != 12 {
		t.Fatal(s, err)
	}
}

func TestCapabilityTree(t *testing.T) {
	id := capBytes(0x80, 0x01, 0, 1, 2, 3, 4, 5)
	c := capClient(t, "", nil,
		capRecord{dot1dStpPortState, "7", capUint(5)}, capRecord{dot1dStpPortDesignatedRoot, "7", id},
		capRecord{dot1dStpPortDesignatedPort, "7", capBytes(0x80, 0x02)}, capRecord{dot1dBasePortIfIndex, "7", capUint(21)})
	s, err := c.SpanningTrees(t.Context())
	if err != nil || len(s.Data) != 1 || s.Data[0].Interface.Value != 21 || s.Data[0].DesignatedPort.Value != 0x8002 || s.Data[0].Root.Value.Priority != 0x8001 {
		t.Fatal(s, err)
	}
	c = capClient(t, "", nil,
		capRecord{ieee8021MstpPortState, "1.12.7", capUint(4)}, capRecord{ieee8021MstpPortState, "2.12.7", capUint(2)},
		capRecord{ieee8021MstpPortRole, "2.12.7", capUint(3)}, capRecord{ieee8021MstpDesignatedRoot, "1.12", id},
		capRecord{ieee8021MstpPortDesignatedBridge, "1.12.7", capBytes(0, 1, 2, 3, 4, 5)})
	s, err = c.SpanningTrees(t.Context())
	if !errors.Is(err, ErrMalformed) || len(s.Data) != 2 || s.Data[0].Root.State != Present || s.Data[1].Role.Value != 3 || s.Data[1].Root.State != Absent {
		t.Fatal(s, err)
	}
}

func TestCapabilityAccessAndPower(t *testing.T) {
	c := capClient(t, "layer3.nexus", nil,
		capRecord{dot1xAuthPaeState, "7", capUint(5)}, capRecord{dot1xAuthAuthControlledPortStatus, "7", capUint(1)},
		capRecord{pethPsePortDetectionStatus, "2.7", capUint(3)}, capRecord{pethPsePortPowerClassifications, "2.7", capUint(3)},
		capRecord{pethMainPseConsumptionPower, "2", capUint(70)}, capRecord{cpeExtPsePortPwrConsumption, "2.7", capUint(4500)},
		capRecord{cpeExtPsePortEntPhyIndex, "2.7", capUint(113)},
		capRecord{entAliasMappingIdentifier, "113.0", Value{Kind: ObjectID, OID: "1.3.6.1.2.1.2.2.1.1.81"}},
		capRecord{cdpCachePowerConsumption, "81.1", capUint(6000)})
	ports, err := c.AccessState(t.Context())
	if err != nil || len(ports.Data) != 1 || ports.Data[0].ControlledPortStatus.Value != 1 {
		t.Fatal(ports, err)
	}
	power, err := c.Power(t.Context())
	if err != nil || len(power.Data) != 1 || power.Data[0].Interface.Value != 81 || power.Data[0].Class.Value != 2 || power.Data[0].NegotiatedMilliwatts.Value != 6000 || power.Data[0].GroupUsedWatts.Value != 70 {
		t.Fatal(power, err)
	}
	c = capClient(t, "layer3.huawei", nil,
		capRecord{hwPoePortPowerStatus, "21", capText("Powered")}, capRecord{hwPoePortPdClass, "21", capUint(4)},
		capRecord{hwPoePortConsumingPower, "21", capUint(0)}, capRecord{ifDescr, "21", capText("GE2/0/3")})
	power, err = c.Power(t.Context())
	if err != nil || len(power.Data) != 1 || power.Data[0].Group != 2 || power.Data[0].Detection.Value != 3 || power.Data[0].ClassLimitMilliwatts.Value != 25500 || power.Data[0].Milliwatts.State != Present {
		t.Fatal(power, err)
	}
}
