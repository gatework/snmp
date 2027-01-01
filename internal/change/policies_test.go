package change

import (
	"context"
	"errors"
	"fmt"
	"math"
	"strings"
	"testing"

	"github.com/gatework/snmp/internal/model"
)

type fixture struct {
	driver     string
	values     map[model.OID]model.Value
	incomplete bool
}

func newFixture(profile string) *fixture {
	return &fixture{driver: profile, values: map[model.OID]model.Value{objectID: {Kind: model.ObjectID, OID: "1.3.6.1.4.1.9"}}}
}

func (f *fixture) Read(_ context.Context, oid model.OID) (model.Value, error) {
	if v, ok := f.values[oid]; ok {
		return v.Clone(), nil
	}
	return model.Value{}, model.ErrMissing
}

func (f *fixture) Walk(_ context.Context, oid model.OID, emit func(model.Index, model.Value) error) (model.Observation, error) {
	for name, v := range f.values {
		if idx, err := name.IndexUnder(oid); err == nil {
			if err := emit(idx, v.Clone()); err != nil {
				return model.Observation{}, err
			}
		}
	}
	if f.incomplete {
		return model.Observation{Completion: model.Partial}, nil
	}
	return model.Observation{Completion: model.Complete}, nil
}

func (f *fixture) put(t *testing.T, key, index string, value model.Value) {
	t.Helper()
	b, ok := lookup(key)
	if !ok {
		t.Fatalf("missing %s.%s", f.driver, key)
	}
	oid := model.OID(b.OID)
	if index != "" {
		oid += "." + model.OID(index)
	}
	f.values[oid] = value
}

func (f *fixture) build(t *testing.T, q ...Request) (Document, error) {
	t.Helper()

	return build(t.Context(), f, Endpoint{Target: "switch:161", Scope: "ctx", DriverID: f.driver, CatalogVersion: "fixture"}, "", q)
}

func (f *fixture) plan(t *testing.T, q Request) Document {
	t.Helper()
	d, err := f.build(t, q)
	if err != nil {
		t.Fatalf("%s %s: %v", f.driver, q.Action, err)
	}
	data, err := d.Export()
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = parsed.Recheck(t.Context(), f); err != nil {
		t.Fatalf("fresh plan rejected: %v", err)
	}
	return d
}

func checkSet(t *testing.T, d Document, i, j int, key, index string, v model.Value) {
	t.Helper()
	if i >= len(d.Steps) || j >= len(d.Steps[i]) {
		t.Fatalf("expected step %d item %d, got %+v", i, j, d.Steps)
	}
	a := d.Steps[i][j]
	if a.Key != key || a.Index != index || !equal(a.Set, v) {
		t.Fatalf("%s: got %+v, want %s.%s=%+v", d.DriverID, a, key, index, v)
	}
}

func TestPortPolicies(t *testing.T) {
	for _, tt := range []struct {
		profile                              string
		request                              Request
		source, mapIndex, destination, index string
		before, after                        int64
	}{
		{"layer2.catalyst", Request{Action: PortSpeed, Interface: 42, Mbps: 1000}, portIfIndex, "4.5", portAdminSpeed, "4.5", 1, 1000000000},
		{"layer2.catalyst", Request{Action: PortDuplex, Interface: 42, Duplex: "half"}, portIfIndex, "4.5", portDuplex, "4.5", 2, 1},
		{"layer2.c1900", Request{Action: PortDuplex, Interface: 42, Duplex: "full"}, swPortIfIndex, "3", swPortFullDuplex, "3", 2, 1},
		{"layer2.c2900", Request{Action: PortDuplex, Interface: 42, Duplex: "full"}, c2900PortIfIndex, "3.4", c2900PortDuplexState, "3.4", 2, 1},
		{"layer2.c2900", Request{Action: PortSpeed, Interface: 42, Mbps: 100}, c2900PortIfIndex, "3.4", c2900PortAdminSpeed, "3.4", 1, 100000000},
		{"layer3.c3550", Request{Action: PortDuplex, Interface: 42, Duplex: "auto"}, portIfIndex, "5.6", portDuplex, "5.6", 2, 4},
		{"layer3.c6500", Request{Action: PortDuplex, Interface: 42, Duplex: "auto"}, portIfIndex, "5.6", portDuplex, "5.6", 2, 4},
		{"layer3.c6500", Request{Action: PortSpeed, Interface: 42, Mbps: 10}, portIfIndex, "5.6", portAdminSpeed, "5.6", 1, 10000000},
	} {
		t.Run(tt.profile+"/"+string(tt.request.Action), func(t *testing.T) {
			f := newFixture(tt.profile)
			f.put(t, tt.source, tt.mapIndex, integer(42))
			f.put(t, tt.destination, tt.index, integer(tt.before))
			if tt.request.automatic() {
				f.put(t, dot3StatsDuplexStatus, "42", integer(3))
			}
			d := f.plan(t, tt.request)
			checkSet(t, d, 0, 0, tt.destination, tt.index, integer(tt.after))
		})
	}
}

func TestHubAndNegotiation(t *testing.T) {
	f := newFixture("layer1.bayhub")
	f.put(t, sysObjectID, "", model.Value{Kind: model.ObjectID, OID: "1.3.6.1.4.1.45.3.26.1"})
	f.put(t, s5EnPortBrdIndx, "6.2", integer(6))
	f.put(t, s5EnPortIndx, "6.2", integer(2))
	f.put(t, s5EnPortPartStatus, "6.2", integer(2))
	d := f.plan(t, Request{Action: PortAdmin, Interface: 281})
	checkSet(t, d, 0, 0, s5EnPortPartStatus, "6.2", integer(3))
	if _, err := newFixture("layer1.s3000").build(t, Request{Action: PortAdmin, Interface: 42, Enabled: true}); !errors.Is(err, model.ErrUnsupported) {
		t.Fatal(err)
	}
	for _, profile := range []string{"layer3.c4000", "layer3.c6500"} {
		f = newFixture(profile)
		if profile == "layer3.c6500" {
			f.put(t, cvsSwitchMode, "", integer(2))
		}
		f.put(t, ifMauIfIndex, "42.1", integer(42))
		f.put(t, ifMauAutoNegAdminStatus, "42.1", integer(1))
		f.put(t, ifMauDefaultType, "42.1", model.Value{Kind: model.ObjectID, OID: "1.3.6.1.2.1.26.4.16"})
		for _, tc := range []struct {
			request Request
			code    string
		}{
			{Request{Action: PortSpeed, Interface: 42, Mbps: 1000}, "30"},
			{Request{Action: PortDuplex, Interface: 42, Duplex: "half"}, "15"},
		} {
			d = f.plan(t, tc.request)
			checkSet(t, d, 0, 0, ifMauDefaultType, "42.1", model.Value{Kind: model.ObjectID, OID: model.OID("1.3.6.1.2.1.26.4." + tc.code)})
			checkSet(t, d, 1, 0, ifMauAutoNegAdminStatus, "42.1", integer(2))
		}
	}
}

func TestBridgeAndAmbiguousMappings(t *testing.T) {
	for _, key := range []Operation{PortPVID, PortVLAN, NativeVLAN, TagVLAN, UntagVLAN} {
		if _, err := newFixture("layer2").build(t, Request{Action: key, Interface: 42, VLAN: 100}); !errors.Is(err, model.ErrUnsupported) {
			t.Fatal(err)
		}
	}
	f := newFixture("layer2.catalyst")
	q := Request{Action: PortDuplex, Interface: 42, Duplex: "full"}
	f.put(t, portIfIndex, "1.2", integer(42))
	f.put(t, portIfIndex, "2.1", integer(42))
	if _, err := f.build(t, q); !errors.Is(err, ErrConflict) {
		t.Fatal(err)
	}
	f.incomplete = true
	if _, err := f.build(t, q); !errors.Is(err, model.ErrIncomplete) {
		t.Fatal(err)
	}
}

func TestVTP(t *testing.T) {
	for _, profile := range []string{"layer3.nexus", "layer3.c9800", "layer3.c6500"} {
		t.Run(profile, func(t *testing.T) {
			f := newFixture(profile)
			f.put(t, ifIndex, "42", integer(42))
			f.put(t, vtpVLANState, "1.10", integer(1))
			f.put(t, vlanTrunkPortNativeVLAN, "42", integer(5))
			f.put(t, vmVLAN, "42", integer(5))
			f.put(t, vlanTrunkPortDynamicState, "42", integer(5))
			for _, test := range []struct {
				action Operation
				key    string
			}{
				{PortVLAN, vmVLAN}, {PortPVID, vlanTrunkPortNativeVLAN}, {NativeVLAN, vlanTrunkPortNativeVLAN},
			} {
				d := f.plan(t, Request{Action: test.action, Interface: 42, VLAN: 10})
				checkSet(t, d, 0, 0, test.key, "42", integer(10))
			}
			f.put(t, vlanTrunkPortDynamicState, "42", integer(2))
			checkSet(t, f.plan(t, Request{Action: NativeVLAN, Interface: 42, VLAN: 10}), 0, 0, vmVLAN, "42", integer(10))
			f.put(t, vlanTrunkPortSetSerialNo, "", integer(math.MaxInt32))
			for section, key := range trunkMembers {
				vid := fmt.Sprint(10 + 1024*section)
				f.put(t, vtpVLANState, "1."+vid, integer(1))

				for _, op := range []Operation{TagVLAN, UntagVLAN} {
					original, changed := byte(0x81), byte(0xa1)
					if op == UntagVLAN {
						original, changed = changed, original
					}
					before, after := []byte{1, original}, []byte{1, changed}
					if section == 0 {
						before, after = append(before, make([]byte, 126)...), append(after, make([]byte, 126)...)
					}
					f.put(t, key, "42", octets(before))
					d := f.plan(t, Request{Action: op, Interface: 42, VLAN: model.VLANID(10 + 1024*section)})
					checkSet(t, d, 0, 0, vlanTrunkPortSetSerialNo, "", integer(math.MaxInt32))
					checkSet(t, d, 0, 1, key, "42", octets(after))
					if d.Steps[0][0].After.Int != 0 || len(d.Steps) != 1 {
						t.Fatal("invalid TestAndIncr")
					}
				}
			}
			f.put(t, vtpVLANState, "1.10", integer(2))
			if _, err := f.build(t, Request{Action: PortPVID, Interface: 42, VLAN: 10}); !errors.Is(err, ErrConflict) {
				t.Fatal(err)
			}
		})
	}
}

func TestDirectBatch(t *testing.T) {
	f := newFixture("layer3.c6500")
	f.put(t, sysName, "", octets([]byte("old")))
	f.put(t, ifAdminStatus, "42", integer(2))
	d, err := f.build(t, Request{Action: Name, Text: "new"}, Request{Action: PortAdmin, Interface: 42, Enabled: true})
	if err != nil || len(d.Steps) != 1 {
		t.Fatal(err)
	}
	checkSet(t, d, 0, 0, sysName, "", octets([]byte("new")))
	checkSet(t, d, 0, 1, ifAdminStatus, "42", integer(1))
	for _, q := range []Request{
		{Action: Name, Interface: 1, Text: "bad"}, {Action: Name, Text: strings.Repeat("x", 256)},
		{Action: PortAdmin}, {Action: PortAdmin, Interface: 42, Text: "99"},
		{Action: PortAdmin, Interface: math.MaxUint32}, {Action: PortSpeed, Interface: 7, Duplex: "half"},
		{Action: CDPInterval, Seconds: 255}, {Action: CDPHoldTime, Seconds: 9},
		{Action: "system.unreviewed", Text: "x"}, {Action: "1.3.6.1.2.1.1.5.0", Text: "x"},
		{Action: Operation(sysName), Text: "new"},
		{Action: PortVLAN, Interface: 42, VLAN: 4095},
	} {
		if _, err := f.build(t, q); !errors.Is(err, ErrInvalid) {
			t.Errorf("%v: %v", q, err)
		}
	}
	if _, err = f.build(t, Request{Action: Name, Text: "new"}, Request{Action: Name, Text: "other"}); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
	if _, err = f.build(t, Request{Action: Name, Text: "new"}, Request{Action: PortDuplex, Interface: 7, Duplex: "full"}); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
}

func TestWriteConstraintsFromSMI(t *testing.T) {
	for _, tc := range []struct {
		driver, key, index string
		request            Request
		limit              int
	}{
		{"layer2.catalyst", portName, "1.2", Request{Action: PortName, Interface: 3}, 20},
		{"layer2.c1900", swPortName, "3", Request{Action: PortName, Interface: 3}, 60},
		{"layer3", entPhysicalAssetID, "3", Request{Action: AssetID, Entity: 3}, 32},
		{"layer3", entPhysicalAlias, "3", Request{Action: EntityAlias, Entity: 3}, 32},
		{"layer2.baystack", rcPortName, "3", Request{Action: PortName, Interface: 3}, 42},
		{"standard", ifAlias, "3", Request{Action: PortAlias, Interface: 3}, 64},
	} {
		f := newFixture(tc.driver)
		f.put(t, tc.key, tc.index, octets([]byte("a")))
		if tc.key == portName {
			f.put(t, portIfIndex, "1.2", integer(3))
		}
		if tc.key == swPortName {
			f.put(t, swPortIfIndex, "3", integer(3))
		}
		q := tc.request
		q.Text = strings.Repeat("A", tc.limit)
		f.plan(t, q)
		q.Text += "B"
		if _, err := f.build(t, q); !errors.Is(err, ErrInvalid) {
			t.Fatal(tc.key, err)
		}
	}
	for _, tc := range []struct {
		key  string
		size int
	}{
		{vlanTrunkPortVlansEnabled, 127},
		{vlanTrunkPortVlansEnabled, 129},
		{vlanTrunkPortVlansEnabled2k, 129},
	} {
		if _, err := destination(tc.key, "3", octets(make([]byte, tc.size))); !errors.Is(err, ErrInvalid) {
			t.Fatal(tc.key, tc.size, err)
		}
	}
}

func TestPolicyDefinitions(t *testing.T) {
	for id, policy := range policies() {
		for op, r := range policy {
			if len(r.Targets) == 0 || (r.Resolver == "" && len(r.Targets) != 1) {
				t.Fatalf("%s %s invalid rule", id, op)
			}
			for _, key := range r.Targets {
				b, ok := lookup(key)
				if !ok || (b.Access != "ReadWrite" && b.Access != "Create") || b.Column != (len(b.layout) > 0) {
					t.Errorf("%s %s: invalid MIB definition %s", id, op, key)
				}
			}
		}
	}
	f := newFixture("unknown")
	if _, err := f.build(t, Request{Action: Name, Text: "other"}); err == nil {
		t.Fatal("unknown driver acquired write permission")
	}
}
