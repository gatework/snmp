package driver

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"reflect"
	"strconv"
	"testing"
	"time"
)

type golden struct {
	Identities []struct {
		ID                           OID
		Description, Expected, Extra string
		Services                     uint8
	}
	Ports struct {
		Input struct {
			Name, Description, Alias map[string]string
			Speed, High              map[string]uint64
		}
		BPS map[string]uint64
	}
	FDB    map[uint32]*string
	Bitmap []BridgePort
}

func readGolden(t *testing.T) golden {
	t.Helper()
	b, e := os.ReadFile("../../testdata/observations.json")
	if e != nil {
		t.Fatal(e)
	}
	var g golden
	if e = json.Unmarshal(b, &g); e != nil {
		t.Fatal(e)
	}
	if len(g.Identities) != 245 {
		t.Fatal("unexpected observation count")
	}
	return g
}

func TestRecordedIdentity(t *testing.T) {
	for n, x := range readGolden(t).Identities {
		t.Run(fmt.Sprintf("%03d_%s", n, x.Expected), func(t *testing.T) {
			p, err := MatchWith(Identity{ObjectID: x.ID, Description: x.Description, Services: x.Services}, Evidence{TeltonikaModel: x.Extra, SynologyVersion: x.Extra})
			if err != nil || p.Driver != x.Expected {
				t.Fatalf("%v => %+v %v", x, p, err)
			}
		})
	}
}
func TestIdentityBoundaries(t *testing.T) {
	for _, tt := range []struct {
		id   Identity
		want string
		err  error
	}{
		{Identity{ObjectID: "1.3.6.1.4.1.25053.3.1.10.1", Description: "", Services: 0}, "", ErrMissing},
		{Identity{ObjectID: "1.3.6.1.4.1.12356.1200", Description: "x", Services: 6}, "layer3.fortinet", nil},
		{Identity{ObjectID: "1.3.6.1.4.1.25053.3.1.1.51", Description: "x", Services: 1}, "layer2.ruckusap", nil},
		{Identity{ObjectID: "1.3.6.1.4.1.57344.1", Description: "x", Services: 2}, "layer3.tachyon", nil},
		{Identity{ObjectID: "1.3.6.1.4.1.5651.1.102.1", Description: "x", Services: 0}, "layer3.maipu", nil},
		{Identity{ObjectID: "1.3.6.1.4.10.9.1", Description: "x", Services: 6}, "layer3", nil},
		{Identity{ObjectID: "", Description: "x", Services: 128}, "", ErrMalformed},
		{Identity{ObjectID: "wrong", Description: "x", Services: 2}, "", ErrInvalidOID},
	} {
		p, e := Match(tt.id)
		if p.Driver != tt.want || !errors.Is(e, tt.err) {
			t.Errorf("%v got %v %v", tt.id, p, e)
		}
	}
}

func TestRecordedInterfaces(t *testing.T) {
	g := readGolden(t).Ports
	in := g.Input
	var rows []VarBind
	scopes := map[OID]Completion{}
	add := func(name string, k string, v Value) {
		oid, e := standard.Resolve(Symbol("IF-MIB::" + name))
		if e != nil {
			t.Fatal(e)
		}
		scopes[oid] = Complete
		rows = append(rows, VarBind{OID: oid + "." + OID(k), Value: v})
	}
	for k := range in.Name {
		n, _ := strconv.ParseInt(k, 10, 64)
		add("ifIndex", k, Value{Kind: Integer, Int: n})
	}
	for name, values := range map[string]map[string]string{"ifName": in.Name, "ifAlias": in.Alias, "ifDescr": in.Description} {
		for k, v := range values {
			add(name, k, Value{Kind: Octets, Bytes: []byte(v)})
		}
	}
	for name, values := range map[string]map[string]uint64{"ifSpeed": in.Speed, "ifHighSpeed": in.High} {
		for k, v := range values {
			add(name, k, Value{Kind: Unsigned, Uint: v})
		}
	}
	run := func() (Sample[[]Interface], error) {
		r, e := NewReplay(rows, scopes, time.Unix(1, 0))
		if e != nil {
			t.Fatal(e)
		}
		c, e := New(r)
		if e != nil {
			t.Fatal(e)
		}
		return c.Interfaces(t.Context())
	}
	got, err := run()
	if err != nil || got.Completion != Complete || len(got.Data) != 3 {
		t.Fatal(got, err)
	}
	for i, row := range got.Data {
		k := fmt.Sprint(row.Index)
		if row.Index != []IfIndex{2, 10, 11}[i] || row.BPS.Value != g.BPS[k] || row.BPS.State != Present {
			t.Errorf("%+v", row)
		}
	}
	if got.Data[2].Alias.State != Absent {
		t.Fatal(got.Data[2])
	}
	o, _ := standard.Resolve("IF-MIB::ifHighSpeed")
	delete(scopes, o)
	got, err = run()
	if !errors.Is(err, ErrOfflineMiss) || got.Completion != Partial {
		t.Fatal(got, err)
	}
	scopes[o] = Complete
	add("ifIndex", "17", Value{Kind: Integer, Int: 16})
	add("ifDescr", "99", Value{Kind: Octets})
	got, err = run()
	if !errors.Is(err, ErrMalformed) || got.Completion != Partial || len(got.Data) != 3 {
		t.Fatal(got, err)
	}
}
func TestRecordedQBridge(t *testing.T) {
	g := readGolden(t)
	p, e := PortList(Value{Kind: Octets, Bytes: []byte{129, 128}})
	if e != nil || !reflect.DeepEqual(p, g.Bitmap) {
		t.Fatal(p, e)
	}
	// The legacy sample includes VLAN 0, which Q-BRIDGE explicitly excludes.
	if want := g.FDB[10]; want == nil || *want != "0" {
		t.Fatal("expected legacy VLAN 0")
	}
	if _, err := FDBVLANs(map[Index]uint32{"0.0": 10}); !errors.Is(err, ErrMalformed) {
		t.Fatal(err)
	}
	delete(g.FDB, 10)
	rows, e := FDBVLANs(map[Index]uint32{"0.100": 7, "0.200": 7, "0.300": 9, "45.100": 7})
	if e != nil || len(rows) != len(g.FDB) || !reflect.DeepEqual(rows[7], []VLANIndex{100, 200}) {
		t.Fatal(rows, e)
	}
	for id, want := range g.FDB {
		v := rows[FDBID(id)]
		if want == nil && len(v) < 2 || want != nil && (len(v) != 1 || fmt.Sprint(v[0]) != *want) {
			t.Fatal(id, v, want)
		}
	}
}
func TestIndexes(t *testing.T) {
	f, err := ParseFDBIndex("9.0.1.2.3.4.255")
	if err != nil || f.ID.State != Present || f.ID.Value != 9 || f.MAC[5] != 255 {
		t.Fatal(f, err)
	}
	for _, i := range []Index{"1.1", "1.00.1.2.3.4.5", "1.0.1.2.3.4.256", "1.0.1.2.3.4.5.6"} {
		if _, e := ParseFDBIndex(i); e == nil {
			t.Fatal(i)
		}
	}
	if _, err := FDBVLANs(map[Index]uint32{"bad": 1}); err == nil {
		t.Fatal("bad time mark")
	}
	for _, s := range []Index{"0", "2147483648", "1.1", "99999999999999"} {
		if _, e := ParseIfIndex(s); e == nil {
			t.Fatal(s)
		}
	}
	for _, b := range []bool{false, true} {
		i := Index("0.5.9")
		if b {
			i = "0.5.1.9"
		}
		r, e := ParseRemoteIndex(i, b)
		if e != nil || r.Port != 5 || r.Remote != 9 || r.V2 != b || b && r.Agent != 1 {
			t.Fatal(r, e)
		}
		if _, e := ParseRemoteIndex(i, !b); e == nil {
			t.Fatal(i)
		}
	}
	if _, e := ParseRemoteIndex("1.0.1", false); e == nil {
		t.Fatal("invalid port")
	}
	if _, e := PortList(Value{Kind: Octets, Bytes: make([]byte, 4097)}); e == nil {
		t.Fatal("too large")
	}
}
func TestSystem(t *testing.T) {
	rec := []VarBind{
		{OID: "1.3.6.1.2.1.1.1.0", Value: Value{Kind: Octets, Bytes: []byte("Example")}},
		{OID: "1.3.6.1.2.1.1.2.0", Value: Value{Kind: ObjectID, OID: ".1.3.6.1.4.1.12356.120.2"}},
		{OID: "1.3.6.1.2.1.1.3.0", Value: Value{Kind: Unsigned, Uint: 0}},
		{OID: "1.3.6.1.2.1.1.5.0", Value: Value{Kind: Missing}},
		{OID: "1.3.6.1.2.1.1.7.0", Value: Value{Kind: Integer, Int: 2}},
	}
	at := time.Unix(10, 0)
	r, _ := NewReplay(rec, nil, at)
	c, _ := New(r)
	s, e := c.System(t.Context())
	p, ep := s.Data.Profile()
	if e != nil || ep != nil || s.Completion != Complete || s.ObservedAt != at || s.Data.Name.State != Absent || s.Data.UptimeTicks.State != Present || p.Rule != "fortiap" {
		t.Fatal(s, e, p, ep)
	}
	rec[4].Value.Int = 128
	r, _ = NewReplay(rec[1:], nil, at)
	c, _ = New(r)
	s, e = c.System(t.Context())
	if !errors.Is(e, ErrOfflineMiss) || !errors.Is(e, ErrMalformed) || s.Completion != Partial || s.Data.Services.State != Invalid {
		t.Fatal(s, e)
	}
}
