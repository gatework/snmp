package ports

import (
	"math"
	"math/bits"
	"strings"
	"time"

	"github.com/gatework/snmp/internal/model"
)

// CounterBound gives a host-verified ceiling in each direction throughout
// both sample windows and the interval between them. Zero means unavailable.
type CounterBound struct {
	Interface                            model.IfIndex
	MaxBitsPerSecond, MaxEventsPerSecond uint64
}

// CounterReason explains why a delta cannot be established.
type CounterReason string

// An empty reason accompanies a valid delta, including zero.
const (
	CounterMissingDevice     CounterReason = "missing_device_id"
	CounterClock             CounterReason = "invalid_interval"
	CounterUptimeMissing     CounterReason = "missing_uptime"
	CounterRestart           CounterReason = "uptime_discontinuity"
	CounterUptimeWrap        CounterReason = "ambiguous_uptime_wrap"
	CounterPortMissing       CounterReason = "unpaired_interface"
	CounterIdentity          CounterReason = "interface_identity"
	CounterReset             CounterReason = "counter_discontinuity"
	CounterContinuityMissing CounterReason = "missing_discontinuity"
	CounterSourceChanged     CounterReason = "source_changed"
	CounterIncomplete        CounterReason = "incomplete_observation"
	CounterUnavailable       CounterReason = "unavailable_counter"
	CounterUnbounded         CounterReason = "missing_bound"
	CounterBoundExceeded     CounterReason = "bound_exceeded"
	CounterAmbiguousWrap     CounterReason = "ambiguous_counter_wrap"
)

// CounterDelta retains both observations even when the rate is unknown.
// PerSecond uses the source units. BitsPerSecond applies only to octets.
type CounterDelta struct {
	Interface                model.IfIndex
	Metric                   CounterMetric
	Before, After            CounterReading
	Delta                    model.Field[uint64]
	PerSecond, BitsPerSecond model.Field[float64]
	Reason                   CounterReason
}

// CounterComparison reports a midpoint interval and its measurement bounds.
type CounterComparison struct {
	Interval, MinInterval, MaxInterval time.Duration
	Reason                             CounterReason
	Metrics                            []CounterDelta
}

// CounterPair holds two immutable observations for the same interface.
// A missing side has a zero index. Each capture uses the same metric order.
type CounterPair struct {
	Before, After *PortCounters
	Bound         CounterBound
	reason        CounterReason
}

// Observed returns the present side for naming metrics, including removed ports.
func (p CounterPair) Observed() *PortCounters {
	if p.After.Index != 0 {
		return p.After
	}
	return p.Before
}

// Delta evaluates one metric without evaluating the rest of the table.
func (p CounterPair) Delta(i int, window CounterComparison) CounterDelta {
	row := p.Observed()
	d := CounterDelta{Interface: row.Index, Metric: row.Readings[i].Metric, Reason: p.reason}
	if p.Before.Index != 0 {
		d.Before = p.Before.Readings[i]
	}
	if p.After.Index != 0 {
		d.After = p.After.Readings[i]
	}
	if d.Reason == "" {
		d.calculate(p.Bound, window.Interval, window.MaxInterval)
	}
	return d
}

// PairCounters merges sorted snapshots once. Keep only a per-port index
// for reports, so viewing one page does not allocate all metric deltas.
func PairCounters(a, b Capture, limits map[model.IfIndex]CounterBound, identified bool) (CounterComparison, []CounterPair) {
	c := CounterComparison{MinInterval: b.Started.Sub(a.Ended), MaxInterval: b.Ended.Sub(a.Started)}
	c.Reason = c.checkWindow(a, b, identified)
	left, right := a.Rows, b.Rows
	pairs := make([]CounterPair, 0, max(len(left), len(right)))
	var missing PortCounters
	for len(left)+len(right) > 0 {
		p := CounterPair{Before: &missing, After: &missing, reason: c.Reason}
		if len(left) > 0 && (len(right) == 0 || left[0].Index <= right[0].Index) {
			p.Before, left = &left[0], left[1:]
		}
		if len(right) > 0 && (p.Before.Index == 0 || p.Before.Index == right[0].Index) {
			p.After, right = &right[0], right[1:]
		}
		p.Bound = limits[p.Observed().Index]
		if p.reason == "" {
			p.reason = portReason(*p.Before, *p.After)
		}
		pairs = append(pairs, p)
	}
	return c, pairs
}

// Compare returns all metrics without retaining either input.
func Compare(a, b Capture, limits map[model.IfIndex]CounterBound, identified bool) CounterComparison {
	c, pairs := PairCounters(a, b, limits, identified)
	if len(pairs) > 0 {
		c.Metrics = make([]CounterDelta, 0, len(pairs)*len(pairs[0].Observed().Readings))
	}
	for _, p := range pairs {
		for i := range p.Observed().Readings {
			c.Metrics = append(c.Metrics, p.Delta(i, c))
		}
	}
	return c
}

const tick = 10 * time.Millisecond

func (c *CounterComparison) checkWindow(a, b Capture, identified bool) CounterReason {
	if a.Started.IsZero() || b.Started.IsZero() || a.Ended.Before(a.Started) || b.Ended.Before(b.Started) || c.MinInterval <= 0 || c.MaxInterval == time.Duration(math.MaxInt64) {
		return CounterClock
	}
	c.Interval = c.MinInterval + (c.MaxInterval-c.MinInterval)/2
	if !identified {
		return CounterMissingDevice
	}
	if a.IndexCompletion != model.Complete || b.IndexCompletion != model.Complete {
		return CounterIncomplete
	}
	if c.MaxInterval >= tick*(1<<32) {
		return CounterUptimeWrap
	}
	for _, v := range []model.Field[uint32]{a.StartTicks, a.EndTicks, b.StartTicks, b.EndTicks} {
		if v.State != model.Present {
			return CounterUptimeMissing
		}
	}
	// Each guard read can occur anywhere in its own sample window.
	// Conservatively allow one tick for the agent's clock quantization.
	if issue := elapsedTicks(a.StartTicks.Value, a.EndTicks.Value, 0, a.Ended.Sub(a.Started)); issue != "" {
		return issue
	}
	if issue := elapsedTicks(b.StartTicks.Value, b.EndTicks.Value, 0, b.Ended.Sub(b.Started)); issue != "" {
		return issue
	}
	if issue := elapsedTicks(a.EndTicks.Value, b.StartTicks.Value, c.MinInterval, c.MaxInterval); issue != "" {
		return issue
	}
	if issue := elapsedTicks(a.StartTicks.Value, b.EndTicks.Value, c.MinInterval, c.MaxInterval); issue != "" {
		return issue
	}
	// A restart after the first read may look like normal tick progression
	// on a recently booted agent. Require uptime older than both windows.
	if time.Duration(b.EndTicks.Value)*tick <= c.MaxInterval {
		return CounterRestart
	}
	return ""
}

func elapsedTicks(a, b uint32, low, high time.Duration) CounterReason {
	d := time.Duration(b-a) * tick
	if d+tick < low || d > high+tick {
		return CounterRestart
	}
	if b < a {
		return CounterUptimeWrap
	}
	return ""
}

// NameEvidence reports whether one window contains a usable native name.
// Some agents return only padding for an unavailable ifName. Preserve the
// original text for comparison so distinct nonblank names never collapse.
func NameEvidence(p PortCounters) string {
	switch {
	case p.Index == 0:
		return "missing"
	case p.Name.State != model.Present || p.NameAfter.State != model.Present ||
		strings.TrimSpace(p.Name.Value) == "" || strings.TrimSpace(p.NameAfter.Value) == "":
		return "unknown"
	case p.Name != p.NameAfter:
		return "changed"
	default:
		return "stable"
	}
}

func portReason(a, b PortCounters) CounterReason {
	switch {
	case a.Index == 0 || b.Index == 0:
		return CounterPortMissing
	case NameEvidence(a) != "stable" || NameEvidence(b) != "stable" || a.Name != b.Name:
		return CounterIdentity
	case a.DiscontinuityTicks.State != model.Present || a.DiscontinuityAfter.State != model.Present || b.DiscontinuityTicks.State != model.Present || b.DiscontinuityAfter.State != model.Present:
		return CounterContinuityMissing
	case a.DiscontinuityTicks != a.DiscontinuityAfter || b.DiscontinuityTicks != b.DiscontinuityAfter || a.DiscontinuityTicks != b.DiscontinuityTicks:
		return CounterReset
	case a.GuardCompletion != model.Complete || b.GuardCompletion != model.Complete:
		return CounterIncomplete
	default:
		return ""
	}
}

func (d *CounterDelta) calculate(bound CounterBound, interval, maximum time.Duration) {
	a, b := d.Before, d.After
	switch {
	case a.Completion != model.Complete || b.Completion != model.Complete:
		d.Reason = CounterIncomplete
		return
	case a.Counter.State != model.Present || b.Counter.State != model.Present:
		d.Reason = CounterUnavailable
		return
	case a.Source != b.Source || a.Counter.Value.Width != b.Counter.Value.Width:
		d.Reason = CounterSourceChanged
		return
	}
	limit, factor := bound.MaxEventsPerSecond, uint64(1)
	if d.Metric == InOctets || d.Metric == OutOctets {
		limit, factor = bound.MaxBitsPerSecond, 8
	}
	x, reason := boundedDelta(a.Counter.Value.Value, b.Counter.Value.Value, a.Counter.Value.Width, limit, maximum, factor)
	// The widest interval rules out hidden wraps. The midpoint used for
	// reporting must itself yield a rate compatible with the ceiling.
	if reason == "" && interval < maximum {
		_, reason = boundedDelta(a.Counter.Value.Value, b.Counter.Value.Value, a.Counter.Value.Width, limit, interval, factor)
	}
	d.Reason = reason
	if reason != "" {
		return
	}
	d.Delta = model.Field[uint64]{State: model.Present, Value: x}
	d.PerSecond = model.Field[float64]{State: model.Present, Value: float64(x) / interval.Seconds()}
	if factor == 8 {
		d.BitsPerSecond = model.Field[float64]{State: model.Present, Value: d.PerSecond.Value * 8}
	}
}

// The possible increments are d + k*2^width. Use exact 128-bit products
// to test both d and d+2^width against the largest feasible increment.
func boundedDelta(before, after uint64, width uint8, rate uint64, span time.Duration, factor uint64) (uint64, CounterReason) {
	if rate == 0 {
		return 0, CounterUnbounded
	}
	d := after - before
	if width == 32 {
		d &= math.MaxUint32
	}
	scale := factor * uint64(time.Second)
	hi, lo := bits.Mul64(rate, uint64(span))
	needHi, needLo := bits.Mul64(d, scale)
	left, borrow := bits.Sub64(lo, needLo, 0)
	avail, underflow := bits.Sub64(hi, needHi, borrow)
	if underflow != 0 {
		return 0, CounterBoundExceeded
	}
	// Subtracting d first avoids representing 2^64 + d as a uint64.
	wrapHi, wrapLo := scale, uint64(0)
	if width == 32 {
		wrapHi, wrapLo = bits.Mul64(1<<32, scale)
	}
	if avail > wrapHi || avail == wrapHi && left >= wrapLo {
		return 0, CounterAmbiguousWrap
	}
	return d, ""
}
