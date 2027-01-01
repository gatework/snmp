package snmp_test

import (
	"context"
	"strconv"
	"testing"

	"github.com/gatework/snmp"
)

// Both paths use the same ordered IF-MIB columns. Index the instances once
// outside the measurement so the reader's GET cost is independent of size.
type portBenchmarkReader struct {
	*snapshotReader
	instances map[snmp.OID]snmp.Value
	gets      int
}

func newPortBenchmarkReader(b *testing.B, n int) *portBenchmarkReader {
	b.Helper()
	r := &portBenchmarkReader{
		snapshotReader: &snapshotReader{tables: make(map[snmp.OID][]snapshotCell), walks: make(map[snmp.OID]int)},
		instances:      make(map[snmp.OID]snmp.Value, 5*n),
	}
	column := func(name snmp.Symbol) func(string, snmp.Value) {
		b.Helper()
		root, err := snmp.DefaultCatalog().Resolve(name)
		if err != nil {
			b.Fatal(err)
		}
		r.tables[root] = make([]snapshotCell, 0, n)
		return func(id string, value snmp.Value) {
			r.tables[root] = append(r.tables[root], snapshotCell{snmp.Index(id), value})
			r.instances[root+"."+snmp.OID(id)] = value
		}
	}
	index := column("IF-MIB::ifIndex")
	desc := column("IF-MIB::ifDescr")
	name := column("IF-MIB::ifName")
	alias := column("IF-MIB::ifAlias")
	speed := column("IF-MIB::ifSpeed")
	for i := range n {
		id := strconv.Itoa(i + 1)
		index(id, integer(int64(i+1)))
		desc(id, octets("Ethernet "+id))
		name(id, octets("eth"+id))
		alias(id, octets("desk-"+id))
		speed(id, snmp.Value{Kind: snmp.Unsigned, Uint: 1_000_000_000})
	}
	return r
}

func (r *portBenchmarkReader) Read(ctx context.Context, oid snmp.OID) (snmp.Value, error) {
	r.gets++
	v, ok := r.instances[oid]
	if !ok {
		return snmp.Value{}, snmp.ErrMissing
	}
	return v, ctx.Err()
}

func (r *portBenchmarkReader) report(b *testing.B) {
	b.Helper()
	total := 0
	for _, count := range r.walks {
		total += count
	}
	b.ReportMetric(float64(r.gets)/float64(b.N), "gets/op")
	b.ReportMetric(float64(total)/float64(b.N), "walks/op")
}

func (r *portBenchmarkReader) reset() {
	r.gets = 0
	clear(r.walks)
}

func BenchmarkPortGet(b *testing.B) {
	for _, n := range []int{48, 2048, 10000} {
		b.Run(strconv.Itoa(n), func(b *testing.B) {
			r := newPortBenchmarkReader(b, n)
			client, err := snmp.New(r)
			if err != nil {
				b.Fatal(err)
			}
			defer client.Close()
			p := client.Device().Ports()
			id := snmp.IfIndex(n)
			name := "eth" + strconv.Itoa(n)
			// Resolve lazy method bindings before timing either operation.
			if _, err := p.Get(b.Context(), id); err != nil {
				b.Fatal(err)
			}
			if _, err := p.List(b.Context()); err != nil {
				b.Fatal(err)
			}
			b.Run("Get", func(b *testing.B) {
				r.reset()
				b.ReportAllocs()
				for b.Loop() {
					row, err := p.Get(b.Context(), id)
					if err != nil || row.Completion != snmp.Complete || row.Data.Index != id || row.Data.Name.Value != name {
						b.Fatal(row, err)
					}
				}
				r.report(b)
			})
			b.Run("List", func(b *testing.B) {
				r.reset()
				b.ReportAllocs()
				for b.Loop() {
					rows, err := p.List(b.Context())
					if err != nil || rows.Completion != snmp.Complete || len(rows.Data) != n || rows.Data[n-1].Index != id || rows.Data[n-1].Name.Value != name {
						b.Fatal(len(rows.Data), err)
					}
				}
				r.report(b)
			})
		})
	}
}
