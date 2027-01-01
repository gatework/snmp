package snmp_test

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/gatework/snmp"
)

type portReader struct {
	walks map[snmp.OID]int
	bad   bool
}

const indexColumn snmp.OID = "1.3.6.1.2.1.2.2.1.1"

func (*portReader) Read(context.Context, snmp.OID) (snmp.Value, error) {
	return snmp.Value{}, snmp.ErrMissing
}
func (r *portReader) Walk(_ context.Context, root snmp.OID, yield func(snmp.Index, snmp.Value) error) (snmp.Observation, error) {
	r.walks[root]++
	s := snmp.Observation{Completion: snmp.Complete, ObservedAt: time.Unix(20, 0)}
	switch root {
	case indexColumn:
		if r.bad {
			return s, yield("42.7", integer(42))
		}
		return s, yield("42", integer(42))
	case "1.3.6.1.2.1.2.2.1.2":
		return s, yield("42", octets(" uplink "))
	case "1.3.6.1.2.1.17.1.4.1.2":
		return s, yield("9", integer(42))
	case "1.3.6.1.2.1.17.4.3.1.2":
		if err := yield("0.1.2.3.4.5", integer(9)); err != nil {
			return s, err
		}
		return s, yield("0.1.2.3.4.6", integer(42))
	}
	return s, nil
}

func TestPortObservation(t *testing.T) {
	r := &portReader{walks: make(map[snmp.OID]int)}
	d := openClient(t, r).Device()
	if d.Capabilities().DriverID != "standard" {
		t.Fatal(d.Capabilities())
	}
	ctx := t.Context()
	for i := 1; i <= 2; i++ {
		row, err := d.Ports().Observe(ctx, 42)
		if err != nil && !errors.Is(err, snmp.ErrIncomplete) {
			t.Fatal(err)
		}
		if row.Data.Port.Description.Value != " uplink " || row.Data.State.Data.Index != 42 || r.walks[indexColumn] != i {
			t.Fatal(row, r.walks, err)
		}
		fdb := row.Data.Forwarding.Data
		if len(fdb) != 1 || fdb[0].Interface.Value != 42 {
			t.Fatal(fdb, err)
		}
	}
	r.bad = true
	bad, err := snmp.ReadColumn(ctx, r, d.Catalog(), snmp.Column[uint64]{Symbol: "IF-MIB::ifIndex", Decode: snmp.Uint64})
	if !errors.Is(err, snmp.ErrMalformed) || bad.Completion != snmp.Partial {
		t.Fatal(bad, err)
	}
}

func TestSnapshotLookupDoesNotRead(t *testing.T) {
	r := &portReader{walks: make(map[snmp.OID]int)}
	rows, err := openClient(t, r).Device().Ports().Snapshot(t.Context(), snmp.PortQuery{State: true})
	if err != nil || rows.Data.Len() != 1 {
		t.Fatal(err, rows)
	}
	for range 100 {
		port, ok := rows.Data.Lookup(42)
		view, found := rows.Data.Observation(42)
		if !ok || !found || port.Index != 42 || view.State.Data.Index != 42 || view.Groups.Completion != snmp.Unverified {
			t.Fatal(view)
		}
	}
	if _, ok := rows.Data.Lookup(9); ok {
		t.Fatal("unknown interface")
	}
	if r.walks[indexColumn] != 1 || r.walks["1.3.6.1.2.1.17.1.4.1.2"] != 0 {
		t.Fatal(r.walks)
	}
}

type snapshotCell struct {
	k snmp.Index
	v snmp.Value
}

type snapshotReader struct {
	tables  map[snmp.OID][]snapshotCell
	walks   map[snmp.OID]int
	partial snmp.OID
}

func (*snapshotReader) Read(context.Context, snmp.OID) (snmp.Value, error) {
	return snmp.Value{}, snmp.ErrMissing
}

func (r *snapshotReader) Walk(ctx context.Context, root snmp.OID, yield func(snmp.Index, snmp.Value) error) (snmp.Observation, error) {
	r.walks[root]++
	obs := snmp.Observation{Completion: snmp.Complete, ObservedAt: time.Unix(123, 0)}
	for _, row := range r.tables[root] {
		if err := ctx.Err(); err != nil {
			return obs, err
		}
		if err := yield(row.k, row.v); err != nil {
			return obs, err
		}
	}
	if root == r.partial {
		obs.Completion = snmp.Partial
	}
	return obs, nil
}

const (
	stackColumn     snmp.OID = "1.3.6.1.2.1.31.1.2.1.3"
	mauColumn       snmp.OID = "1.3.6.1.2.1.26.2.1.1.1"
	mauConfigured   snmp.OID = "1.3.6.1.2.1.26.2.1.1.11"
	lldpDescription snmp.OID = "1.0.8802.1.1.2.1.3.7.1.4"
	remoteChassis   snmp.OID = "1.0.8802.1.1.2.1.4.1.1.5"
)

// Generate numeric-order rows once. One explicit LLDP and bridge mapping
// per port allows each benchmark to exercise the full association path.
func newSnapshotReader(n int) *snapshotReader {
	tables := make(map[snmp.OID][]snapshotCell)
	add := func(oid snmp.OID, k snmp.Index, v snmp.Value) {
		tables[oid] = append(tables[oid], snapshotCell{k, v})
	}
	for i := 1; i <= n; i++ {
		id := snmp.Index(strconv.Itoa(i))
		name := octets("eth" + string(id))
		add(indexColumn, id, integer(int64(i)))
		add("1.3.6.1.2.1.2.2.1.2", id, name)
		add("1.3.6.1.2.1.17.1.4.1.2", id, integer(int64(i)))
		add("1.3.6.1.2.1.17.7.1.2.2.1.2", snmp.Index(fmt.Sprintf("7.0.1.2.3.%d.%d", i/256, i%256)), integer(int64(i)))
		add(lldpDescription, id, name)
		add(remoteChassis, "0."+id+".1", name)
	}
	add("1.3.6.1.2.1.17.7.1.4.2.1.3", "0.100", integer(7))
	return &snapshotReader{tables: tables, walks: make(map[snmp.OID]int)}
}

func TestSnapshotRelatedPorts(t *testing.T) {
	t.Parallel()
	r := newSnapshotReader(4)
	r.tables[stackColumn] = []snapshotCell{{"3.1", integer(1)}, {"3.2", integer(1)}, {"4.1", integer(1)}}
	r.tables["1.3.6.1.2.1.2.2.1.3"] = []snapshotCell{{"3", integer(161)}, {"4", integer(135)}}
	r.tables[mauColumn] = []snapshotCell{{"1.1", integer(1)}, {"1.2", integer(1)}}
	r.tables[mauConfigured] = []snapshotCell{{"1.1", snmp.Value{Kind: snmp.ObjectID, OID: "1.3.6.1.2.1.26.4.30"}}}
	// LLDP's fourth local port has only a coincident port number.
	r.tables[lldpDescription] = r.tables[lldpDescription][:3]
	c := openClient(t, r)
	q := snmp.PortQuery{State: true, Media: true, Stack: true, Groups: true, Neighbors: true, Forwarding: true}
	s, err := c.Device().Ports().Snapshot(t.Context(), q)
	if err != nil || s.Completion != snmp.Complete || s.Data.Len() != 4 {
		t.Fatal(err, s)
	}
	walks := maps.Clone(r.walks)
	for root, n := range walks {
		if n != 1 {
			t.Fatalf("%s walked %d times", root, n)
		}
	}
	for _, row := range []struct {
		id                              snmp.IfIndex
		media, stack, groups, neighbors int
	}{
		{1, 2, 2, 1, 1}, {2, 0, 1, 1, 1}, {3, 0, 2, 1, 1}, {4, 0, 1, 0, 0},
	} {
		got, ok := s.Data.Observation(row.id)
		if !ok || len(got.Media.Data) != row.media || len(got.Stack.Data) != row.stack || len(got.Groups.Data) != row.groups || len(got.Neighbors.Data) != row.neighbors || len(got.Forwarding.Data) != 1 {
			t.Fatalf("ifIndex %d: %+v", row.id, got)
		}
	}
	all := slices.Collect(s.Data.All())
	if len(all) != 4 || all[0].Index != 1 || all[3].Index != 4 || !maps.Equal(r.walks, walks) {
		t.Fatal(all, r.walks)
	}
	r.partial = mauColumn
	s, err = c.Device().Ports().Snapshot(t.Context(), snmp.PortQuery{Media: true, Stack: true})
	row, ok := s.Data.Observation(1)
	if !errors.Is(err, snmp.ErrIncomplete) || !ok || s.Completion != snmp.Partial || row.Media.Completion != snmp.Partial || row.Stack.Completion != snmp.Complete || len(row.Stack.Data) != 2 || row.Groups.Completion != snmp.Unverified {
		t.Fatal(row, err)
	}
}

func BenchmarkPortSnapshot(b *testing.B) {
	for _, n := range []int{48, 2048} {
		b.Run(strconv.Itoa(n), func(b *testing.B) {
			r := newSnapshotReader(n)
			client, err := snmp.New(r)
			if err != nil {
				b.Fatal(err)
			}
			b.Cleanup(func() {
				if err := client.Close(); err != nil {
					b.Error(err)
				}
			})
			p := client.Device().Ports()
			q := snmp.PortQuery{Neighbors: true, Forwarding: true}
			b.Run("Collect", func(b *testing.B) {
				clear(r.walks)
				b.ReportAllocs()
				for b.Loop() {
					s, err := p.Snapshot(b.Context(), q)
					if err != nil || s.Data.Len() != n {
						b.Fatal(s.Data.Len(), err)
					}
				}
				total := 0
				for _, num := range r.walks {
					total += num
				}
				b.ReportMetric(float64(total)/float64(b.N), "walks/op")
			})
			s, err := p.Snapshot(b.Context(), q)
			if err != nil {
				b.Fatal(err)
			}
			b.Run("Lookup", func(b *testing.B) {
				b.ReportAllocs()
				id := snmp.IfIndex(n)
				for b.Loop() {
					if _, ok := s.Data.Lookup(id); !ok {
						b.Fatal(id)
					}
				}
			})
			b.Run("Observation", func(b *testing.B) {
				b.ReportAllocs()
				id := snmp.IfIndex(n)
				for b.Loop() {
					o, ok := s.Data.Observation(id)
					if !ok || len(o.Neighbors.Data) != 1 || len(o.Forwarding.Data) != 1 {
						b.Fatal(o)
					}
				}
			})
		})
	}
}

func TestPartialPrimaryIsNeverWalkedAgain(t *testing.T) {
	r := newSnapshotReader(1)
	r.partial = indexColumn
	s, err := openClient(t, r).Device().Ports().Snapshot(t.Context(), snmp.PortQuery{State: true})
	v, ok := s.Data.Observation(1)
	if !errors.Is(err, snmp.ErrIncomplete) || !ok || v.State.Data.Index != 1 || r.walks[indexColumn] != 1 {
		t.Fatalf("primary walks %d, state %+v, err %v", r.walks[indexColumn], v.State, err)
	}
}

func TestPortKeyUsesOriginalText(t *testing.T) {
	t.Parallel()
	r := newSnapshotReader(2)
	const desc = "1.3.6.1.2.1.2.2.1.2"
	const name = "1.3.6.1.2.1.31.1.1.1.1"
	const alias = "1.3.6.1.2.1.31.1.1.1.18"
	r.tables[desc] = []snapshotCell{{"1", octets("Gi\x001\n")}, {"2", octets("Gi1")}}
	r.tables[name] = []snapshotCell{{"1", octets("a\tb")}, {"2", octets("a b")}}
	r.tables[alias] = []snapshotCell{{"1", octets("wan\r\n")}}
	got, err := openClient(t, r).Device().Ports().Snapshot(t.Context(), snmp.PortQuery{})
	if err != nil {
		t.Fatal(err)
	}
	for key, id := range map[string]snmp.IfIndex{"Gi\x001\n": 1, "Gi1": 2, "a\tb": 1, "a b": 2, "wan\r\n": 1} {
		m := got.Data.LookupKey(key)
		if m.Completion != snmp.Complete || len(m.Data) != 1 || m.Data[0].Interface != id || len(m.Data[0].Evidence) != 1 {
			t.Errorf("key %q matched %+v", key, m)
		}
	}
	row, ok := got.Data.Lookup(1)
	if !ok || row.Description.Value != "Gi1" || row.Name.Value != "a b" || row.Alias.Value != "wan  " || len(got.Data.LookupKey("wan  ").Data) != 0 {
		t.Fatal("display text became a lookup key", row)
	}
	for _, oid := range []snmp.OID{desc, name, alias} {
		if r.walks[oid] != 1 {
			t.Errorf("walks of %s: %d", oid, r.walks[oid])
		}
	}
}
