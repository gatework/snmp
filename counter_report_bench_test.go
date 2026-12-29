package snmp_test

import (
	"strconv"
	"testing"
	"time"

	"github.com/gatework/snmp"
)

func reportSample(tb testing.TB, n int, tick uint64) snmp.CounterSnapshot {
	tb.Helper()
	recorded := counterReplay(tb, n, time.Unix(100+int64(tick/100), 0), tick, tick, 1)
	client, err := snmp.New(recorded, snmp.WithDeviceID("west"))
	if err != nil {
		tb.Fatal(err)
	}
	defer client.Close()
	s, err := client.Device().Ports().SampleCounters(tb.Context(), snmp.CounterQuery{})
	if err != nil || s.Len() != n {
		tb.Fatal(err, s.Len())
	}
	return s
}

// Include report construction. A host may only consume the first page.
func BenchmarkCounterReport(b *testing.B) {
	for _, n := range []int{48, 2048} {
		b.Run(strconv.Itoa(n), func(b *testing.B) {
			before, after := reportSample(b, n, 10000), reportSample(b, n, 11000)
			limits := make([]snmp.CounterBound, n)
			for i := range limits {
				limits[i] = snmp.CounterBound{Interface: snmp.IfIndex(i + 1), MaxBitsPerSecond: 1_000_000_000, MaxEventsPerSecond: 5_000_000}
			}
			req := snmp.PageRequest{Device: "west", Snapshot: "samples"}
			b.Run("readings", func(b *testing.B) {
				b.ReportAllocs()
				for b.Loop() {
					page, err := after.CounterReport().PageV2(req)
					if err != nil || len(page.Rows) != 25 || page.Rows[0].Counter.Value != "11000" || page.Next == "" {
						b.Fatal(err, len(page.Rows))
					}
				}
			})
			b.Run("rates", func(b *testing.B) {
				b.ReportAllocs()
				for b.Loop() {
					report, err := snmp.RateReport(before, after, limits)
					if err != nil {
						b.Fatal(err)
					}
					page, err := report.PageV2(req)
					if err != nil || len(page.Rows) != 25 || page.Rows[0].Counter.Delta != "1000" || page.Next == "" {
						b.Fatal(err, len(page.Rows))
					}
				}
			})
		})
	}
}
