package snmp_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"strconv"
	"testing"

	"github.com/gatework/snmp"
)

func TestCounterReportPagination(t *testing.T) {
	t.Parallel()
	a, b := reportSample(t, 48, 10000), reportSample(t, 48, 11000)
	limits := []snmp.CounterBound{{Interface: 1, MaxBitsPerSecond: 1_000_000_000, MaxEventsPerSecond: 5_000_000}, {Interface: 48, MaxBitsPerSecond: 1_000_000_000}}
	want, err := snmp.CompareCounters(a, b, limits)
	if err != nil {
		t.Fatal(err)
	}
	rates, err := snmp.RateReport(a, b, limits)
	if err != nil {
		t.Fatal(err)
	}
	clear(limits)
	for _, tt := range []struct {
		name   string
		report snmp.Report
		rates  bool
	}{
		{"counters", b.CounterReport(), false}, {"rates", rates, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			req := snmp.PageRequest{Device: "west", Snapshot: "pair"}
			bad := req
			bad.Device = "east"
			if _, err := tt.report.PageV2(bad); !errors.Is(err, snmp.ErrPage) {
				t.Fatal("wrong device accepted", err)
			}
			if _, err := tt.report.Page(req); !errors.Is(err, snmp.ErrPage) {
				t.Fatal("v1 unexpectedly accepted", err)
			}
			for _, n := range []int{11, 100} {
				req.Cursor, req.Limit = "", n
				i := 0
				for {
					page, err := tt.report.PageV2(req)
					if err != nil || len(page.Rows) == 0 || len(page.Rows) > n {
						t.Fatal(err, len(page.Rows))
					}
					data, e := json.Marshal(page)
					if e != nil || len(data) > 64<<10 {
						t.Fatal(e, len(data))
					}
					for _, row := range page.Rows {
						m := want.Metrics[i]
						c := row.Counter
						if c == nil || row.IfIndex != m.Interface || row.Source != m.After.Source || row.Name != string(m.Metric) || c.Value != strconv.FormatUint(m.After.Counter.Value.Value, 10) {
							t.Fatalf("lost metric at %d: %+v", i, row)
						}
						if tt.rates {
							if c.Reason != string(m.Reason) || c.PreviousSource != m.Before.Source || c.IdentityMatch == nil || !*c.IdentityMatch {
								t.Fatal(i, row, *c)
							}
							if m.Delta.State == snmp.Present && (c.Delta != strconv.FormatUint(m.Delta.Value, 10) || c.PerSecond == nil || *c.PerSecond != m.PerSecond.Value) {
								t.Fatal(i, row, *c)
							}
							*c.IdentityMatch = false
						}
						c.Value = "edited"
						i++
					}
					if page.Next == "" {
						break
					}
					req.Cursor = page.Next
				}
				if i != len(want.Metrics) {
					t.Fatal(i, len(want.Metrics))
				}
			}
		})
	}
}

func TestBlankCounterIdentity(t *testing.T) {
	t.Parallel()
	blank := func(tick uint64) snmp.CounterSnapshot {
		t.Helper()
		data, err := json.Marshal(reportSample(t, 1, tick))
		if err != nil {
			t.Fatal(err)
		}
		// Some agents pad unavailable names with spaces.
		b, err := snmp.ParseCounterSnapshot(bytes.ReplaceAll(data, []byte("eth1"), []byte("    ")))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	before, after := blank(10000), blank(11000)
	bounds := []snmp.CounterBound{{Interface: 1, MaxBitsPerSecond: 1000}}
	got, err := snmp.CompareCounters(before, after, bounds)
	if err != nil || got.Metrics[0].Reason != snmp.CounterIdentity || got.Metrics[0].Delta.State != snmp.Unknown {
		t.Error("unusable name accepted", err, got.Metrics[0])
	}
	r, err := snmp.RateReport(before, after, bounds)
	if err != nil {
		t.Fatal(err)
	}
	page, err := r.PageV2(snmp.PageRequest{Device: "west", Snapshot: "blank", Limit: 1})
	if err != nil || len(page.Rows) != 1 {
		t.Fatal(err, page)
	}
	cell := page.Rows[0].Counter
	if cell.Guard.Identity != "unknown" || cell.IdentityMatch != nil || cell.Reason != string(snmp.CounterIdentity) || cell.Value != "11000" {
		t.Fatal(cell)
	}
}
