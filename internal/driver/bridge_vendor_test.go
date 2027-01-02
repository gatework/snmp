package driver

import (
	"errors"
	"slices"
	"testing"
)

func TestHuaweiVRP(t *testing.T) {
	const root OID = "1.3.6.1.4.1.2011.5.25.42.2.1.3.1.4"
	const ports OID = "1.3.6.1.4.1.2011.5.25.42.1.1.1.3.1.2"
	const old OID = "1.3.6.1.2.1.17.4.3.1.2"
	const v5 = "0.17.34.51.68.85.111.1.48"
	const v8 = "0.17.34.51.68.86.222.0"
	records := append(identityFixture("1.3.6.1.4.1.2011.999", "Fixture", 6),
		VarBind{OID: root + "." + v5, Value: capUint(42)}, VarBind{OID: root + "." + v8, Value: capUint(42)},
		VarBind{OID: ports + ".3", Value: capUint(42)})
	c := observedClient(t, records, map[OID]Completion{root: Complete, ports: Complete, old: Unsupported, "1.3.6.1.2.1.17.7.1.2.2.1.2": Unsupported})
	if s, err := c.Forwarding(t.Context()); !errors.Is(err, ErrUnsupported) || len(s.Data) > 0 {
		t.Fatal(s, err)
	}
	if _, err := c.Discover(t.Context()); err != nil {
		t.Fatal(err)
	}
	s, err := c.Forwarding(t.Context())
	if err != nil || s.Completion != Complete || len(s.Data) != 2 || s.Data[0].Port.Value != 3 || s.Data[0].Key.ID.State != Absent || s.Data[1].Key.ID.State != Absent || s.Data[1].Interface.Value != 42 || !slices.Equal(s.Data[1].VLANs.Values(), []VLANIndex{222}) {
		t.Fatal(s, err)
	}
	if s.Data[0].Key.MAC != [6]byte{0, 17, 34, 51, 68, 85} || !slices.Equal(s.Data[0].VLANs.Values(), []VLANIndex{111}) {
		t.Fatal(s.Data[0])
	}
	for _, bad := range []Index{"1.2.3", "1.2.3.4.5.6.10.1", "1.2.3.4.5.6.4095.0", "256.2.3.4.5.6.10.0"} {
		if _, _, e := huaweiKey(bad); !errors.Is(e, ErrMalformed) {
			t.Error(bad, e)
		}
	}
}

func TestHuaweiRetainsConflictingSource(t *testing.T) {
	const old = "BRIDGE-MIB::dot1dTpFdbPort"
	rec := []capRecord{
		{huaweiFDB, "0.17.34.51.68.85.111.1.48", capUint(42)},
		{huaweiPortIndex, "3", capUint(42)},
		{old, "0.17.34.51.68.85", capUint(7)},
		{dot1dBasePortIfIndex, "7", capUint(44)},
	}
	c := capClient(t, "", map[Symbol]Completion{huaweiFDB: Complete, huaweiPortIndex: Complete}, rec...)
	c.profile.Store(&Profile{Driver: "layer3.huawei"})
	got, err := c.Forwarding(t.Context())
	if err != nil || len(got.Data) != 2 || got.Data[1].Interface.Value != 44 {
		t.Fatal(got, err)
	}
}
