package driver

import (
	"fmt"
	"testing"
	"time"
)

// Compare a single VLAN with a fully shared database. A regression to
// per-entry VLAN copies would add about 780 MiB to every large iteration.
func BenchmarkSharedFDB(b *testing.B) {
	for _, n := range []int{1, 4094} {
		b.Run(fmt.Sprintf("50000_MACs_%d_VLANs", n), func(b *testing.B) {
			const count = 50000
			const fdb OID = "1.3.6.1.2.1.17.7.1.2.2.1.2"
			const status OID = "1.3.6.1.2.1.17.7.1.2.2.1.3"
			const vlans OID = "1.3.6.1.2.1.17.7.1.4.2.1.3"
			const mapping OID = "1.3.6.1.2.1.17.1.4.1.2"
			records := make([]VarBind, 0, 2*count+n+1)
			for i := range count {
				suffix := OID(fmt.Sprintf(".7.2.0.0.0.%d.%d", i/256, i%256))
				records = append(records, VarBind{OID: fdb + suffix, Value: capUint(3)}, VarBind{OID: status + suffix, Value: capUint(3)})
			}
			for i := range n {
				records = append(records, VarBind{OID: vlans + OID(fmt.Sprintf(".0.%d", i+1)), Value: capUint(7)})
			}
			records = append(records, VarBind{OID: mapping + ".3", Value: capUint(33)})
			replay, err := NewReplay(records, map[OID]Completion{fdb: Complete, status: Complete, vlans: Complete, mapping: Complete}, time.Time{})
			if err != nil {
				b.Fatal(err)
			}
			c, err := New(replay)
			if err != nil {
				b.Fatal(err)
			}
			b.Cleanup(func() { c.Close() })
			// Exclude the lazy embedded MIB initialization from both samples.
			if _, err := c.Forwarding(b.Context()); err != nil {
				b.Fatal(err)
			}
			b.ReportAllocs()
			for b.Loop() {
				rows, err := c.Forwarding(b.Context())
				if err != nil || len(rows.Data) != count || rows.Data[count-1].VLANs.Len() != n {
					b.Fatal(err, len(rows.Data))
				}
			}
		})
	}
}
