package ports

import (
	"math"
	"testing"
	"time"

	"github.com/gatework/snmp/internal/model"
)

func TestUniqueCounterDelta(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name                 string
		before, after, limit uint64
		width                uint8
		span                 time.Duration
		factor               uint64
		delta                uint64
		reason               CounterReason
	}{
		{"real zero", 0, 0, 1000, 32, time.Second, 1, 0, ""},
		{"one wrap", math.MaxUint32 - 1, 1, 3, 32, time.Second, 1, 3, ""},
		{"max below next", 9, 12, 1<<32 + 2, 32, time.Second, 1, 3, ""},
		{"positive ambiguity", 9, 12, 1<<32 + 3, 32, time.Second, 1, 0, CounterAmbiguousWrap},
		{"two wraps", math.MaxUint32 - 1, 1, 1<<32 + 3, 32, time.Second, 1, 0, CounterAmbiguousWrap},
		{"contradiction", 1, 2, 7, 32, time.Second, 8, 0, CounterBoundExceeded},
		{"missing limit", 0, 2, 0, 64, time.Second, 8, 0, CounterUnbounded},
		{"wide product", math.MaxUint64, 0, math.MaxUint64, 64, time.Second * 8, 8, 1, ""},
		{"wide ambiguity", 0, 1, math.MaxUint64, 64, time.Second * 9, 8, 0, CounterAmbiguousWrap},
		{"largest possible", 0, math.MaxUint64, math.MaxUint64, 64, time.Second, 1, math.MaxUint64, ""},
		{"small interval", 1, 3, 8000, 64, time.Millisecond, 8, 0, CounterBoundExceeded},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			delta, reason := boundedDelta(tt.before, tt.after, tt.width, tt.limit, tt.span, tt.factor)
			if delta != tt.delta || reason != tt.reason {
				t.Fatalf("delta %d reason %q", delta, reason)
			}
		})
	}
}

func testCounterCapture(sec int64, ticks uint32, value uint64) Capture {
	at := time.Unix(sec, 0)
	uptime := model.Field[uint32]{State: model.Present, Value: ticks}
	n := model.Field[string]{State: model.Present, Value: "eth1"}
	disc := model.Field[uint32]{State: model.Present}
	r := CounterReading{Metric: InErrors, Source: "IF-MIB::ifInErrors", Completion: model.Complete, Counter: model.Field[Counter]{State: model.Present, Value: Counter{Width: 32, Value: value}}}
	p := PortCounters{Index: 1, Name: n, NameAfter: n, DiscontinuityTicks: disc, DiscontinuityAfter: disc, GuardCompletion: model.Complete, Readings: []CounterReading{r}}
	return Capture{Started: at, Ended: at.Add(5 * time.Second), StartTicks: uptime, EndTicks: uptime, Completion: model.Complete, IndexCompletion: model.Complete, Rows: []PortCounters{p}}
}

func TestCounterGuards(t *testing.T) {
	t.Parallel()
	limits := map[model.IfIndex]CounterBound{1: {Interface: 1, MaxEventsPerSecond: 10}}
	for _, tt := range []struct {
		want CounterReason
		edit func(a, b *Capture)
	}{
		{CounterBoundExceeded, func(_, b *Capture) { b.Rows[0].Readings[0].Counter.Value.Value = 150 }},
		{CounterRestart, func(a, b *Capture) { *a = testCounterCapture(0, 100, 50); *b = testCounterCapture(10, 1100, 60) }},
		{CounterUptimeMissing, func(a, _ *Capture) { a.EndTicks.State = model.Absent }},
		{CounterClock, func(a, b *Capture) { b.Started = a.Ended }},
		{CounterPortMissing, func(a, _ *Capture) { a.Rows = nil }},
		{CounterIdentity, func(_, b *Capture) { b.Rows[0].NameAfter.Value = "eth2" }},
		{CounterReset, func(a, _ *Capture) { a.Rows[0].DiscontinuityAfter.Value = 1 }},
		{CounterContinuityMissing, func(_, b *Capture) { b.Rows[0].DiscontinuityTicks.State = model.Unknown }},
		{CounterSourceChanged, func(_, b *Capture) { b.Rows[0].Readings[0].Source = "other" }},
		{CounterUnavailable, func(a, _ *Capture) { a.Rows[0].Readings[0].Counter.State = model.Absent }},
		{CounterIncomplete, func(a, _ *Capture) { a.Rows[0].Readings[0].Completion = model.Partial }},
	} {
		t.Run(string(tt.want), func(t *testing.T) {
			t.Parallel()
			a, b := testCounterCapture(0, 10000, 0), testCounterCapture(10, 11000, 50)
			tt.edit(&a, &b)
			m := Compare(a, b, limits, true).Metrics[0]
			if m.Reason != tt.want || m.Delta.State != model.Unknown || m.PerSecond.State != model.Unknown {
				t.Fatalf("unexpected determination: %+v", m)
			}
		})
	}
}

func TestCounterIndependentMetrics(t *testing.T) {
	t.Parallel()
	a, b := testCounterCapture(0, 10000, 0), testCounterCapture(10, 11000, 50)
	for _, s := range []*Capture{&a, &b} {
		r := s.Rows[0].Readings[0]
		r.Completion, r.Metric, r.Source = model.Partial, OutErrors, "IF-MIB::ifOutErrors"
		s.Rows[0].Readings = append(s.Rows[0].Readings, r)
		s.Completion = model.Partial
	}
	limits := map[model.IfIndex]CounterBound{1: {Interface: 1, MaxEventsPerSecond: 10}}
	if m := Compare(a, b, limits, false); m.Reason != CounterMissingDevice || m.Metrics[0].Delta.State == model.Present {
		t.Fatal(m)
	}
	got := Compare(a, b, limits, true)
	if got.MinInterval != 5*time.Second || got.MaxInterval != 15*time.Second || got.Metrics[0].Delta.Value != 50 || got.Metrics[0].PerSecond.Value != 5 || got.Metrics[1].Reason != CounterIncomplete {
		t.Fatal(got)
	}
}
