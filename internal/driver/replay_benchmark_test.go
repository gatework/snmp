package driver

import (
	"fmt"
	"testing"
	"time"
)

func BenchmarkReplayWalk(b *testing.B) {
	const root OID = "1.3.6.1.2.1.2.2.1.5"
	records := make([]VarBind, 0, 20000)
	for col := 1; col <= 20; col++ {
		for row := 1; row <= 1000; row++ {
			records = append(records, VarBind{OID: OID(fmt.Sprintf("1.3.6.1.2.1.2.2.1.%d.%d", col, row)), Value: Value{Kind: Unsigned, Uint: 1000}})
		}
	}
	r, err := NewReplay(records, map[OID]Completion{root: Complete}, time.Time{})
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		n := 0
		_, err := r.Walk(b.Context(), root, func(Index, Value) error { n++; return nil })
		if err != nil || n != 1000 {
			b.Fatal(n, err)
		}
	}
}
