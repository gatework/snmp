package snmp_test

import (
	"context"
	"errors"
	"math"
	"slices"
	"testing"
	"time"

	"github.com/gosnmp/gosnmp"

	"github.com/gatework/snmp"
)

const (
	portIndex42          = indexColumn + ".42"
	portDescr42 snmp.OID = "1.3.6.1.2.1.2.2.1.2.42"
	portName42  snmp.OID = "1.3.6.1.2.1.31.1.1.1.1.42"
	portAlias42 snmp.OID = "1.3.6.1.2.1.31.1.1.1.18.42"
	portSpeed42 snmp.OID = "1.3.6.1.2.1.2.2.1.5.42"
	portHigh42  snmp.OID = "1.3.6.1.2.1.31.1.1.1.15.42"
)

// The walk data deliberately describes a different device. A GET must
// never borrow a successful walk to fill gaps in an instance response.
type exactPortReader struct {
	*methodReader
	gets   []snmp.OID
	faults map[snmp.OID]error
}

func exactPorts() *exactPortReader {
	r := &exactPortReader{methodReader: fixtureMethods("Laboratory"), faults: make(map[snmp.OID]error)}
	r.values[portIndex42] = integer(42)
	r.values[portDescr42] = octets("Gi\x001\n")
	r.values[portName42] = octets("edge\t42")
	r.values[portAlias42] = octets("desk\n")
	r.values[portSpeed42] = snmp.Value{Kind: snmp.Unsigned, Uint: 1_000_000_000}
	return r
}

func (r *exactPortReader) Read(ctx context.Context, oid snmp.OID) (snmp.Value, error) {
	r.gets = append(r.gets, oid)
	if err := r.faults[oid]; err != nil {
		return snmp.Value{}, err
	}
	return r.methodReader.Read(ctx, oid)
}

func TestPortGet(t *testing.T) {
	t.Parallel()
	r := exactPorts()
	p := openClient(t, r).Device().Ports()
	want := []snmp.OID{portIndex42, portDescr42, portName42, portAlias42, portSpeed42}
	got, err := p.Get(t.Context(), 42)
	row := got.Data
	if err != nil || got.Completion != snmp.Complete || row.Index != 42 || row.Name.Value != "edge 42" ||
		row.Alias.Value != "desk " || row.Description.Value != "Gi1" || row.BPS.Value != 1_000_000_000 ||
		row.HighSpeed.State != snmp.Unknown || len(r.walks) != 0 || !slices.Equal(r.gets, want) {
		t.Fatal(got, err, r.gets, r.walks)
	}
	r.values[portSpeed42] = snmp.Value{Kind: snmp.Unsigned, Uint: math.MaxUint32}
	r.values[portHigh42] = snmp.Value{Kind: snmp.Unsigned, Uint: 100_000}
	delete(r.values, portAlias42)
	r.gets = nil
	got, err = p.Get(t.Context(), 42)
	if err != nil || got.Data.BPS.Value != 100_000_000_000 || got.Data.Alias.State != snmp.Absent ||
		!slices.Equal(r.gets, append(want, portHigh42)) || len(r.walks) != 0 {
		t.Fatal(got, err, r.gets, r.walks)
	}
	delete(r.values, portHigh42)
	got, err = p.Get(t.Context(), 42)
	if !errors.Is(err, snmp.ErrIncomplete) || got.Completion != snmp.Partial || got.Data.BPS.State != snmp.Absent {
		t.Fatal(got, err)
	}
}

func TestPortGetIdentity(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		value  snmp.Value
		fault  error
		status snmp.Completion
		cause  error
	}{
		{"absent", snmp.Value{Kind: snmp.Missing, BERType: 0x81}, nil, snmp.Complete, snmp.ErrMissing},
		{"unavailable", snmp.Value{Kind: snmp.Missing, BERType: 0x80}, nil, snmp.Unsupported, snmp.ErrNoSuchObject},
		{"wrong port", integer(43), nil, snmp.Partial, snmp.ErrMalformed},
		{"wrong BER", snmp.Value{Kind: snmp.Unsigned, Uint: 42, BERType: 0x41}, nil, snmp.Partial, snmp.ErrMalformed},
		{"unrecorded", snmp.Value{}, snmp.ErrOfflineMiss, snmp.Partial, snmp.ErrOfflineMiss},
		{"timeout", snmp.Value{}, errors.Join(snmp.ErrMissing, context.DeadlineExceeded), snmp.Partial, context.DeadlineExceeded},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := exactPorts()
			r.values[portIndex42], r.faults[portIndex42] = tc.value, tc.fault
			got, err := openClient(t, r).Device().Ports().Get(t.Context(), 42)
			if !errors.Is(err, tc.cause) || got.Completion != tc.status || got.Data.Index != 0 ||
				!slices.Equal(r.gets, []snmp.OID{portIndex42}) || len(r.walks) != 0 {
				t.Fatal(got, err, r.gets, r.walks)
			}
		})
	}
	r := exactPorts()
	p := openClient(t, r).Device().Ports()
	for _, id := range []snmp.IfIndex{0, 1 << 31} {
		if _, err := p.Get(t.Context(), id); !errors.Is(err, snmp.ErrMalformed) {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := p.Get(ctx, 42); !errors.Is(err, context.Canceled) || len(r.gets)+len(r.walks) != 0 {
		t.Fatal(err, r.gets, r.walks)
	}
}

func TestPortGetPartialReplay(t *testing.T) {
	t.Parallel()
	at := time.Unix(100, 0)
	replay, err := snmp.NewReplay([]snmp.VarBind{
		{OID: portIndex42, Value: integer(42)}, {OID: portName42, Value: octets("xe42")},
		{OID: portSpeed42, Value: snmp.Value{Kind: snmp.Unsigned, Uint: 1, BERType: 0x41}},
	}, nil, at)
	if err != nil {
		t.Fatal(err)
	}
	got, err := openClient(t, replay).Device().Ports().Get(t.Context(), 42)
	if !errors.Is(err, snmp.ErrIncomplete) || !errors.Is(err, snmp.ErrMalformed) || !errors.Is(err, snmp.ErrOfflineMiss) ||
		got.Completion != snmp.Partial || !got.ObservedAt.Equal(at) || got.Data.Name.Value != "xe42" ||
		got.Data.Alias.State != snmp.Unknown || got.Data.Speed.State != snmp.Invalid || got.Data.BPS.State != snmp.Invalid {
		t.Fatal(got, err)
	}
}

func TestPortGetProfile(t *testing.T) {
	t.Parallel()
	doc := []byte(`{"version":1,"rules":[{"id":"lab","match":{"objectID":"1.3.6.1.4.1.59991"},"methods":{
	"ports.name":{"fallbackOnEmpty":true,"sources":[{"symbol":"IF-MIB::ifName"},{"symbol":"IF-MIB::ifDescr"}]},
	"ports.alias":{"sources":[{"symbol":"CISCO-STACK-MIB::portName","indexBy":"CISCO-STACK-MIB::portIfIndex"}]}
	}}]}`)
	lib, err := snmp.LoadLibrary(t.Context(), snmp.LibraryConfig{Rules: doc})
	if err != nil {
		t.Fatal(err)
	}
	r := exactPorts()
	delete(r.values, portName42)
	d, err := openClient(t, r, snmp.WithLibrary(lib)).Discover(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	name, err := d.Catalog().Resolve("CISCO-STACK-MIB::portName")
	if err != nil {
		t.Fatal(err)
	}
	link, err := d.Catalog().Resolve("CISCO-STACK-MIB::portIfIndex")
	if err != nil {
		t.Fatal(err)
	}
	r.tables[name] = []snapshotCell{{"2.7", octets("uplink")}, {"2.8", octets("other")}}
	r.tables[link] = []snapshotCell{{"2.7", integer(42)}, {"2.8", integer(43)}}
	got, err := d.Ports().Get(t.Context(), 42)
	if err != nil || got.Data.Name.State != snmp.Absent || got.Data.Alias.Value != "uplink" ||
		len(r.walks) != 2 || r.walks[name] != 1 || r.walks[link] != 1 {
		t.Fatal(got, err, r.walks)
	}
	r.tables[link][1].v = integer(42)
	got, err = d.Ports().Get(t.Context(), 42)
	if !errors.Is(err, snmp.ErrMalformed) || got.Completion != snmp.Partial || got.Data.Alias.State != snmp.Invalid {
		t.Fatal(got, err)
	}
}

func TestPortGetRequestBudget(t *testing.T) {
	t.Parallel()
	for _, limit := range []int{4, 5} {
		gets := map[string]gosnmp.SnmpPDU{
			"." + string(portIndex42): {Type: gosnmp.Integer, Value: 42},
			"." + string(portDescr42): {Type: gosnmp.OctetString, Value: []byte("uplink")},
			"." + string(portName42):  {Type: gosnmp.OctetString, Value: []byte("xe42")},
			"." + string(portAlias42): {Type: gosnmp.NoSuchInstance},
		}
		if limit == 5 {
			gets["."+string(portSpeed42)] = gosnmp.SnmpPDU{Type: gosnmp.Gauge32, Value: uint32(1000)}
		}
		cfg, _ := openAgent(t, gets, nil)
		cfg.MaxRequests = limit
		client, err := snmp.Dial(t.Context(), cfg)
		if err != nil {
			t.Fatal(err)
		}
		got, err := client.Device().Ports().Get(t.Context(), 42)
		if closeErr := client.Close(); closeErr != nil {
			t.Fatal(closeErr)
		}
		if got.Data.Name.Value != "xe42" || got.Data.Alias.State != snmp.Absent {
			t.Fatal(got, err)
		}
		if limit == 4 {
			if !errors.Is(err, snmp.ErrBudgetExceeded) || got.Completion != snmp.Partial || got.Data.Speed.State != snmp.Unknown {
				t.Fatal(got, err)
			}
		} else if err != nil || got.Completion != snmp.Complete || got.Data.BPS.Value != 1000 {
			t.Fatal(got, err)
		}
	}
}

func TestPortGetSparseMerge(t *testing.T) {
	t.Parallel()
	doc := []byte(`{"version":1,"rules":[{"id":"lab","match":{"objectID":"1.3.6.1.4.1.59991"},"methods":{
	"ports.name":{"merge":true,"sources":[{"symbol":"IF-MIB::ifName"},{"symbol":"IF-MIB::ifDescr"}]},
	"ports.alias":{"disabled":true}
	}}]}`)
	lib, err := snmp.LoadLibrary(t.Context(), snmp.LibraryConfig{Rules: doc})
	if err != nil {
		t.Fatal(err)
	}
	r := exactPorts()
	d, err := openClient(t, r, snmp.WithLibrary(lib)).Discover(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	p := d.Ports()
	got, err := p.Get(t.Context(), 42)
	if !errors.Is(err, snmp.ErrMalformed) || got.Data.Name.State != snmp.Invalid {
		t.Fatal(got, err)
	}
	delete(r.values, portName42)
	r.values[portDescr42] = octets("uplink")
	r.gets = nil
	got, err = p.Get(t.Context(), 42)
	if err != nil || got.Data.Name.Value != "uplink" || got.Data.Alias.State != snmp.Unknown ||
		!slices.Equal(r.gets, []snmp.OID{portIndex42, portDescr42, portName42, portSpeed42}) {
		t.Fatal(got, err, r.gets)
	}
	delete(r.values, portDescr42)
	got, err = p.Get(t.Context(), 42)
	if err != nil || got.Data.Name.State != snmp.Absent || len(r.walks) != 0 {
		t.Fatal(got, err, r.walks)
	}
}
