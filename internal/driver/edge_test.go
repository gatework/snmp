package driver

import "testing"

func TestBridgeEdgeIdentity(t *testing.T) {
	for _, tc := range []struct {
		sym, bridge Symbol
		key         Index
		component   uint32
	}{{rstpEdge, dot1dBasePortIfIndex, "7", 0}, {cistEdge, ieeePortInterface, "8.7", 8}} {
		f := newSwitchFixture(t, "", cistEdge)
		f.put(t, tc.sym, tc.key, capUint(1))
		f.put(t, tc.bridge, tc.key, capUint(42))
		rows, err := f.client(t).EdgePorts(t.Context())
		if err != nil || len(rows.Data) != 1 || rows.Data[0].Component.Value != tc.component || rows.Data[0].Interface.Value != 42 || !rows.Data[0].Operational.Value {
			t.Fatal(rows, err)
		}
	}
}
