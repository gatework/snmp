package driver

import (
	"errors"
	"slices"
	"testing"
)

func TestInstantSerialRole(t *testing.T) {
	t.Parallel()
	const (
		first     = "0.1.2.3.4.5"
		second    = "0.1.2.3.4.6"
		conductor = "AI-AP-MIB::aiConductorIPAddress"
		master    = "AI-AP-MIB::aiMasterIPAddress"
	)
	one := []capRecord{
		{"AI-AP-MIB::aiVirtualControllerVersion", "", capText("8.10.0")},
		{aiAPIPAddress, first, capBytes(192, 0, 2, 1)}, {aiAPSerialNum, first, capText("AP-one")},
	}
	cluster := slices.Clone(one)
	cluster = append(cluster, capRecord{aiAPIPAddress, second, capBytes(192, 0, 2, 2)}, capRecord{aiAPSerialNum, second, capText("AP-two")})
	missing := Value{Kind: Missing}
	for _, tc := range []struct {
		name           string
		leader, legacy Value
		want           string
	}{
		{"first", capBytes(192, 0, 2, 1), capBytes(192, 0, 2, 2), "AP-one"},
		{"failover", capBytes(192, 0, 2, 2), capBytes(192, 0, 2, 1), "AP-two"},
		{"legacy", capBytes(0, 0, 0, 0), capBytes(192, 0, 2, 2), "AP-two"},
		{"absent", missing, missing, ""},
		{"unmatched", capBytes(192, 0, 2, 3), capBytes(192, 0, 2, 1), ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			rows := append([]capRecord{{conductor, "", tc.leader}, {master, "", tc.legacy}}, cluster...)
			c := capClient(t, "layer3.arubainstant", nil, rows...)
			got, err := c.Inventory(t.Context())
			if err != nil || got.Completion != Complete || got.Data.Serial.State == Present || got.Data.SerialCandidate.Value != tc.want {
				t.Fatal(got, err)
			}
		})
	}
	c := capClient(t, "layer3.arubainstant", nil, one...)
	got, err := c.Inventory(t.Context())
	if err != nil || got.Data.Serial.Value != "AP-one" {
		t.Fatal(got, err)
	}
	c = capClient(t, "layer3.arubainstant", map[Symbol]Completion{aiAPIPAddress: Partial}, one...)
	got, err = c.Inventory(t.Context())
	if !errors.Is(err, ErrIncomplete) || got.Data.Serial.State == Present || got.Data.SerialCandidate.State == Present {
		t.Fatal(got, err)
	}
}

func TestInstantDuplicateAddress(t *testing.T) {
	t.Parallel()
	ip := capBytes(192, 0, 2, 1)
	c := capClient(t, "layer3.arubainstant", nil,
		capRecord{"AI-AP-MIB::aiVirtualControllerVersion", "", capText("8.10.0")},
		capRecord{"AI-AP-MIB::aiConductorIPAddress", "", ip},
		capRecord{aiAPIPAddress, "0.1.2.3.4.5", ip}, capRecord{aiAPSerialNum, "0.1.2.3.4.5", capText("AP-one")},
		capRecord{aiAPIPAddress, "0.1.2.3.4.6", ip})
	got, err := c.Inventory(t.Context())
	if !errors.Is(err, ErrMalformed) || got.Completion != Partial || got.Data.SerialCandidate.State == Present {
		t.Fatal(got, err)
	}
}

func TestInstantBaseMAC(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name     string
		bridge   Value
		want     string
		coverage Completion
	}{
		{"bridge", capBytes(2, 0, 0, 0, 0, 3), "02:00:00:00:00:03", Complete},
		{"zero", capBytes(0, 0, 0, 0, 0, 0), "02:00:00:00:00:02", Complete},
		{"partial", capBytes(0, 0, 0, 0, 0, 0), "", Partial},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			c := capClient(t, "layer3.arubainstant", map[Symbol]Completion{ifPhysAddress: tc.coverage},
				capRecord{ifDescr, "1", capText("eth1")}, capRecord{ifPhysAddress, "1", capBytes(2, 0, 0, 0, 0, 1)},
				capRecord{ifDescr, "2", capText("eth0")}, capRecord{ifPhysAddress, "2", capBytes(2, 0, 0, 0, 0, 2)},
				capRecord{ifDescr, "3", capText("BR0")}, capRecord{ifPhysAddress, "3", tc.bridge})
			got, err := c.BaseMAC(t.Context())
			if got.Completion != tc.coverage || got.Data.Value.String() != tc.want || errors.Is(err, ErrIncomplete) != (tc.coverage == Partial) {
				t.Fatal(got, err)
			}
		})
	}
}

func TestPlatformBaseMAC(t *testing.T) {
	t.Parallel()
	for _, tc := range []baseFixture{
		{Owner: "layer2.mikrotikswos", Inputs: map[string]any{"lldp_loc_id_type": float64(7), "lldp_loc_id_os": "02:00:00:00:00:01"}},
		{Owner: "layer2.mikrotikswos", Inputs: map[string]any{"lldp_loc_id_type": nil, "mac": "hex:020000000001"}},
		{Owner: "layer3.avayagateway", Inputs: map[string]any{"mac": "hex:020000000001"}},
	} {
		got, err := tc.client(t).BaseMAC(t.Context())
		if err != nil || got.Completion != Complete || got.Data.Value.String() != "02:00:00:00:00:01" {
			t.Fatal(tc.Owner, got, err)
		}
	}
}

func TestInstantBaseMACConflict(t *testing.T) {
	t.Parallel()
	c := capClient(t, "layer3.arubainstant", nil,
		capRecord{ifDescr, "1", capText("BR0")}, capRecord{ifPhysAddress, "1", capBytes(2, 0, 0, 0, 0, 1)},
		capRecord{ifDescr, "2", capText("BR0")}, capRecord{ifPhysAddress, "2", capBytes(2, 0, 0, 0, 0, 2)},
		capRecord{ifDescr, "3", capText("eth0")}, capRecord{ifPhysAddress, "3", capBytes(2, 0, 0, 0, 0, 3)})
	got, err := c.BaseMAC(t.Context())
	if !errors.Is(err, ErrMalformed) || got.Completion != Partial || got.Data.State != Invalid {
		t.Fatal(got, err)
	}
}
