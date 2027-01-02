package driver

import (
	"errors"
	"testing"
)

func TestMLTIdentityConflicts(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		id, dp uint64
		ports  byte
	}{
		{"duplicate logical interface", 6144, 7, 0x03},
		{"shared designated member", 6145, 5, 0x05},
		{"shared other member", 6145, 7, 0x09},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := lagFixture(t, "layer3.voss", qBridgeStatus, dot1qVLANFdbID)
			// A third, unrelated MLT must survive the conflict.
			for i, row := range []struct {
				id, dp uint64
				ports  byte
			}{{6144, 5, 0x0c}, {tc.id, tc.dp, tc.ports}, {6146, 2, 0x20}} {
				k := numberKey(uint32(i + 1))
				f.put(t, rapidIndex, k, capUint(row.id))
				f.put(t, rapidDP, k, capUint(row.dp))
				f.put(t, rapidPorts, k, capBytes(row.ports))
				f.put(t, qBridgeFDB, "10.2.0.0.0.0."+k, capUint(row.id))
			}
			for _, n := range []uint32{2, 5, 7} {
				f.put(t, dot1dBasePortIfIndex, numberKey(n), capUint(uint64(n)))
			}
			c := f.client(t)
			groups, err := c.LinkGroups(t.Context())
			if !errors.Is(err, ErrMalformed) || groups.Completion != Partial || len(groups.Data) != 1 || groups.Data[0].Interface != 2 {
				t.Errorf("groups: %+v %v", groups, err)
			}
			rows, err := c.Forwarding(t.Context())
			if !errors.Is(err, ErrMalformed) || rows.Completion != Partial || len(rows.Data) != 3 {
				t.Fatal(rows, err)
			}
			for _, row := range rows.Data[:2] {
				if row.DesignatedMember.State != Invalid || row.Port.State == Present || row.Aggregate.State != Present {
					t.Fatal(row)
				}
			}
			if row := rows.Data[2]; row.Aggregate.Value != 6146 || row.DesignatedMember.Value != 2 || row.Port.Value != 2 {
				t.Fatal(row)
			}
		})
	}
}
