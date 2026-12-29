package driver

import (
	"strconv"
	"testing"
	"time"

	"github.com/gatework/snmp/internal/query"
)

func BenchmarkParseOID(b *testing.B) {
	const instance = ".1.3.6.1.2.1.17.7.1.2.2.1.2.100.8.0.39.14.162.255"
	b.ReportAllocs()
	for b.Loop() {
		if _, err := ParseOID(instance); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkReadColumn(b *testing.B) {
	const root OID = "1.3.6.1.2.1.17.7.1.2.2.1.2"
	const symbol Symbol = "Q-BRIDGE-MIB::dot1qTpFdbPort"
	records := make([]VarBind, 1000)
	for i := range records {
		suffix := ".100.8.0.39.14." + strconv.Itoa(i/256) + "." + strconv.Itoa(i%256)
		records[i] = VarBind{OID: root + OID(suffix), Value: Value{Kind: Unsigned, Uint: uint64(i + 1)}}
	}
	r, err := NewReplay(records, map[OID]Completion{root: Complete}, time.Unix(100, 0))
	if err != nil {
		b.Fatal(err)
	}
	spec := query.Column[uint32]{Symbol: symbol, Decode: unsigned32}
	b.ReportAllocs()
	for b.Loop() {
		col, err := query.ReadColumn(b.Context(), r, standard, spec)
		if err != nil || len(col.Data) != len(records) {
			b.Fatal(err, len(col.Data))
		}
	}
}
