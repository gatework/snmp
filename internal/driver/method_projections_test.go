package driver

import (
	"bytes"
	"errors"
	"testing"

	"github.com/gatework/snmp/internal/profile"
	"github.com/gatework/snmp/internal/query"
)

func TestVLANNameProjection(t *testing.T) {
	records := []capRecord{
		{dot1qVLANStaticName, "100", capText("standard")}, {dot1qVLANFdbID, "0.100", capUint(7)},
		{vtpVLANName, "9.100", capText("domain 9")}, {vtpVLANName, "8.100", capText("domain 8")},
		{ieeeVLANName, "2.100", capText("component")}, {ieeeDatabase, "9.2.100", capUint(7)},
	}
	for _, tc := range []struct {
		driver      string
		source      Symbol
		key, suffix Index
		want        string
		count       int
	}{
		{"", dot1qVLANStaticName, "0.100", "100", "standard", 1},
		{"layer3.nexus", vtpVLANName, "8.100", "8.100", "domain 8", 2},
		{"layer3.arubacx", ieeeVLANName, "9.2.100", "2.100", "component", 1},
	} {
		c := capClient(t, tc.driver, nil, records...)
		got, err := c.readProjection(t.Context(), "switching.vlan_name", query.Selection{})
		if err != nil || got.Completion != Complete || len(got.Data) != tc.count {
			t.Fatal(got, err)
		}
		row := got.Data[0]
		if row.SourceIndex != tc.suffix || row.Index != tc.key || row.Symbol != tc.source || row.Raw.State != Unknown || string(row.Value.Value.Bytes) != tc.want {
			t.Fatal(row)
		}
	}
}

func TestNativeMethodProjections(t *testing.T) {
	c := capClient(t, "", nil,
		capRecord{lldpRemChassisID, "0.3.1", capText("neighbor")},
		capRecord{entPhysicalClass, "1", capUint(3)}, capRecord{entPhysicalClass, "2", capUint(4)},
		capRecord{entPhysicalSerialNum, "2", capText("asset")},
		capRecord{dot1xAuthPaeState, "7", capUint(5)})
	for _, tc := range []struct {
		name   string
		key    Index
		want   string
		number uint64
	}{
		{"topology.neighbors", "", "neighbor", 0},
		{"chassis.serial", "2", "asset", 0},
		{"access.authenticator_state", "7", "", 5},
	} {
		got, err := c.readProjection(t.Context(), tc.name, query.Selection{Exact: tc.key})
		if err != nil || got.Completion != Complete || len(got.Data) != 1 {
			t.Fatal(got, err)
		}
		row := got.Data[0]
		wantRaw := Unknown
		if tc.key != "" {
			wantRaw = Present
		}
		if row.Raw.State != wantRaw || row.SourceIndex == "" || row.Symbol == "" || row.Value.State != Present || row.Value.Value.Uint != tc.number || string(row.Value.Value.Bytes) != tc.want || row.Value.Value.Kind != projectionSchemas()[tc.name].Kind {
			t.Fatal(row)
		}
	}
	for name := range projectionSchemas() {
		if _, err := c.readProjection(t.Context(), name, query.Selection{Prefix: "1"}); !errors.Is(err, ErrMalformed) {
			t.Fatal(name, err)
		}
	}
	if _, err := c.readProjection(t.Context(), "unknown.method", query.Selection{}); !errors.Is(err, ErrUnsupported) {
		t.Fatal(err)
	}
}

func TestIndependentProjectionSources(t *testing.T) {
	const old = "BRIDGE-MIB::dot1dTpFdbPort"
	c := capClient(t, "", map[Symbol]Completion{huaweiFDB: Complete, huaweiPortIndex: Complete},
		capRecord{huaweiFDB, "0.17.34.51.68.85.111.1.48", capUint(42)}, capRecord{huaweiPortIndex, "3", capUint(42)},
		capRecord{old, "0.17.34.51.68.85", capUint(7)}, capRecord{dot1dBasePortIfIndex, "7", capUint(44)})
	c.profile.Store(&Profile{Driver: "layer3.huawei"})
	fdb, err := c.readProjection(t.Context(), "switching.forwarding", query.Selection{})
	if err != nil || len(fdb.Data) != 2 || fdb.Data[0].Symbol != huaweiFDB || fdb.Data[1].Symbol != old || fdb.Data[0].Value.Value.Uint != 42 || fdb.Data[1].Value.Value.Uint != 44 {
		t.Fatal(fdb, err)
	}

	c = vrfClient(t, "layer3", "", map[Symbol]Completion{ipNetToMediaPhysAddress: Partial}, vrfGoldenRows()...)
	ip, err := c.readProjection(t.Context(), "routing.bindings", query.Selection{})
	if !errors.Is(err, ErrIncomplete) || ip.Completion != Partial || len(ip.Data) != 8 || ip.Data[0].Symbol == "" {
		t.Fatal(ip, err)
	}

	c = capClient(t, "layer3.aruba", nil,
		capRecord{nUserAPBSSID, "6.7.8.9.10.11.192.0.2.11", capBytes(11, 10, 9, 8, 7, 6)},
		capRecord{nUserAPBSSID, "6.7.8.9.10.11.192.0.2.12", capBytes(11, 10, 9, 8, 7, 6)})
	station, err := c.readProjection(t.Context(), "wireless.associations", query.Selection{})
	if err != nil || len(station.Data) != 2 || station.Data[0].SourceIndex == station.Data[1].SourceIndex || !bytes.Equal(station.Data[1].Value.Value.Bytes, []byte{6, 7, 8, 9, 10, 11}) {
		t.Fatal(station, err)
	}

	c = capClient(t, "layer3.nexus", nil, capRecord{cnvoVNetVLAN, "1.10000", capUint(300)}, capRecord{cnvoVNetVNIType, "1.10000", capUint(2)})
	svc, err := c.readProjection(t.Context(), "services.vlan", query.Selection{})
	if err != nil || len(svc.Data) != 1 || svc.Data[0].Index != "1.10000" || svc.Data[0].Value.Value.Uint != 300 {
		t.Fatal(svc, err)
	}
}

func TestSelectNativeProjection(t *testing.T) {
	const doc = `{"version":1,"rules":[{"id":"approved","match":{"driver":"standard"},"providers":{"switching":"layer3.nexus"},"methods":{"switching.names":{"sources":[{"algorithm":"switching.vlan_name"}]}}}]}`
	c := capClient(t, "", nil, capRecord{vtpVLANName, "8.123", capText("test")})
	rules, err := profile.Compile([]byte(doc), c.Directory, Algorithms())
	if err != nil {
		t.Fatal(err)
	}
	view, err := rules.Bind(c.Profile().Driver, Identity{}, "")
	if err != nil {
		t.Fatal(err)
	}
	v := c.viewFor(c.Profile(), view)
	for _, name := range []string{"switching.names", "switching.vlan_name"} {
		d, err := v.Business(name)
		if err != nil || d.Schema != projectionSchemas()["switching.vlan_name"] {
			t.Fatal(d, err)
		}
		rows, err := v.ReadBusiness(t.Context(), name, query.Selection{})
		if err != nil || len(rows.Data) != 1 || rows.Data[0].Index != "8.123" || string(rows.Data[0].Value.Value.Bytes) != "test" {
			t.Fatal(rows, err)
		}
	}
	if _, err := c.Business("switching.names"); !errors.Is(err, ErrUnsupported) {
		t.Fatal("alias leaked to another view", err)
	}
	if v.Profile() != c.Profile() {
		t.Fatal("rule changed native identity")
	}
}
