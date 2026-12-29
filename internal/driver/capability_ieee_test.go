package driver

import "testing"

func TestClient_ComponentIsolation(t *testing.T) {
	c := capClient(t, "layer3.arubacx", nil,
		capRecord{ieeeDatabase, "0.1.8", capUint(7)}, capRecord{ieeeDatabase, "0.2.8", capUint(19)},
		capRecord{ieeeVLANName, "1.8", capText("one")}, capRecord{ieeeVLANName, "2.8", capText("two")},
		capRecord{ieeeEgress, "0.1.8", capBytes(0x40)}, capRecord{ieeeEgress, "0.2.8", capBytes(0x40)},
		capRecord{ieeeUntagged, "0.1.8", capBytes(0x40)}, capRecord{ieeeUntagged, "0.2.8", capBytes(0)},
		capRecord{ieeePortInterface, "1.2", capUint(91)}, capRecord{ieeePortInterface, "2.2", capUint(92)},
		capRecord{ieeePVID, "1.2", capUint(8)}, capRecord{ieeePVID, "2.2", capUint(0)},
		capRecord{ieeeTreeState, "1.2", capUint(3)}, capRecord{ieeeTreeState, "2.2", capUint(5)},
		capRecord{ieee8021MstpPortState, "1.7.2", capUint(3)}, capRecord{ieee8021MstpPortState, "2.7.2", capUint(5)},
		capRecord{ieee8021MstpPortRole, "1.7.2", capUint(2)}, capRecord{ieeeTreeRole, "2.2", capUint(4)})
	vlans, err := c.VLANs(t.Context())
	if err != nil || len(vlans.Data) != 2 || vlans.Data[0].Name.Value != "one" || vlans.Data[1].Name.Value != "two" || vlans.Data[1].DatabaseID.Value != 19 {
		t.Fatal(vlans, err)
	}
	members, err := c.Memberships(t.Context())
	if err != nil || len(members.Data) != 2 || members.Data[0].Interface.Value != 91 || !members.Data[0].Untagged.Value || members.Data[1].Interface.Value != 92 || members.Data[1].PVID.State != Absent {
		t.Fatal(members, err)
	}
	trees, err := c.SpanningTrees(t.Context())
	if err != nil || len(trees.Data) != 4 || trees.Data[1].Instance != 0 || trees.Data[1].Role.Value != 4 || trees.Data[2].Role.Value != 2 || trees.Data[3].Interface.Value != 92 {
		t.Fatal(trees, err)
	}
}
