package snmp

import (
	"fmt"
	"iter"
	"strconv"

	"github.com/gatework/snmp/internal/ports"
)

func tickText(v Field[uint32]) string {
	if v.State != Present {
		return ""
	}
	return strconv.FormatUint(uint64(v.Value), 10)
}

func (s CounterSnapshot) guard(p PortCounters) CounterGuard {
	start, end := s.Uptime()
	return CounterGuard{
		Identity:    ports.NameEvidence(p),
		StartUptime: tickText(start), EndUptime: tickText(end),
		StartDiscontinuity: tickText(p.DiscontinuityTicks), EndDiscontinuity: tickText(p.DiscontinuityAfter),
		Completion: completionName(p.GuardCompletion),
	}
}

// All ports carry the same ordered metric set, including absent cells.
// Seek directly to the requested offset. Project evidence only for cells
// admitted by the page iterator, even when the next port is unpaired.
func (s CounterSnapshot) metricReport(operation string, status Completion, count int,
	portAt func(int) *PortCounters, project func(int, int, ResultRow) ResultRowV2,
) Report {
	width := 0
	if count > 0 {
		width = len(portAt(0).Readings)
	}
	return Report{
		snapshot:  &CollectionSnapshot{device: s.DeviceID(), protocol: s.ProtocolContext(), scope: s.Scope(), observed: s.EndedAt()},
		operation: operation, status: status,
		seek: func(start int) iter.Seq[ResultRow] {
			return func(yield func(ResultRow) bool) {
				for i := start; i < count*width; i++ {
					port := portAt(i / width)
					index := Index(strconv.FormatUint(uint64(port.Index), 10))
					if !yield(ResultRow{IfIndex: port.Index, Index: index, Name: string(port.Readings[i%width].Metric)}) {
						return
					}
				}
			}
		},
		detail: func(i int, base ResultRow) ResultRowV2 {
			return project(i/width, i%width, base)
		},
	}
}

// CounterReport presents one snapshot as a paged v2 result. The page's
// completion describes acquisition, independently of missing individual cells.
func (s CounterSnapshot) CounterReport() Report {
	portAt := func(i int) *PortCounters { return &s.capture.Rows[i] }
	return s.metricReport("port.counters", s.Completion(), s.Len(), portAt, func(i, j int, base ResultRow) ResultRowV2 {
		p := portAt(i)
		return s.counterRow(base, p.Readings[j], s.guard(*p))
	})
}

func readingValue(r CounterReading) string {
	if r.Counter.State != Present {
		return ""
	}
	return strconv.FormatUint(r.Counter.Value.Value, 10)
}

func (s CounterSnapshot) counterRow(base ResultRow, r CounterReading, guard CounterGuard) ResultRowV2 {
	cell := &CounterEvidence{
		StartedAt: s.StartedAt(), EndedAt: s.EndedAt(), Guard: guard, Width: r.Counter.Value.Width,
		Completion: completionName(r.Completion), State: fieldState(r.Counter.State), Value: readingValue(r),
	}
	base.Kind, base.Source, base.State, base.Summary = "counter", r.Source, cell.State, cell.Value
	row := ResultRowV2{ResultRow: base, Counter: cell}
	if r.Source != "" {
		row.SourceIndex = base.Index
	}
	return row
}

// RateReport pairs the immutable snapshots and copies the bounds once.
// PageV2 calculates only the requested metrics. The host must rotate the
// snapshot ID when bounds change.
func RateReport(before, after CounterSnapshot, bounds []CounterBound) (Report, error) {
	limits, err := counterLimits(before, after, bounds)
	if err != nil {
		return Report{}, err
	}
	window, pairs := ports.PairCounters(before.capture, after.capture, limits, before.device != "")
	status := after.Completion()
	if before.Completion() != status {
		status = Partial
	}
	portAt := func(i int) *PortCounters { return pairs[i].Observed() }
	return after.metricReport("port.rates", status, len(pairs), portAt, func(i, j int, base ResultRow) ResultRowV2 {
		p := pairs[i]
		m := p.Delta(j, window)
		row := after.counterRow(base, m.After, after.guard(*p.After))
		c := row.Counter
		c.PreviousStart, c.PreviousEnd = before.StartedAt(), before.EndedAt()
		c.PreviousValue, c.PreviousSource, c.PreviousWidth = readingValue(m.Before), m.Before.Source, m.Before.Counter.Value.Width
		c.PreviousState, c.PreviousCompletion = fieldState(m.Before.Counter.State), completionName(m.Before.Completion)
		c.IntervalSeconds = window.Interval.Seconds()
		c.MinIntervalSeconds, c.MaxIntervalSeconds = window.MinInterval.Seconds(), window.MaxInterval.Seconds()
		c.PreviousGuard = before.guard(*p.Before)
		if c.PreviousGuard.Identity == "stable" && c.Guard.Identity == "stable" {
			c.IdentityMatch = new(p.Before.Name == p.After.Name)
		}
		applyDelta(&row, m, p.Bound)
		return row
	}), nil
}

func applyDelta(r *ResultRowV2, m CounterDelta, bound CounterBound) {
	c := r.Counter
	if m.Metric == InOctets || m.Metric == OutOctets {
		if bound.MaxBitsPerSecond != 0 {
			c.MaxBitsPerSecond = strconv.FormatUint(bound.MaxBitsPerSecond, 10)
		}
	} else if bound.MaxEventsPerSecond != 0 {
		c.MaxEventsPerSecond = strconv.FormatUint(bound.MaxEventsPerSecond, 10)
	}
	c.Reason = string(m.Reason)
	r.Kind, r.Name, r.State, r.Derived, r.Summary = "rate", string(m.Metric), "unknown", true, c.Reason
	if m.Delta.State == Present {
		r.State = "present"
		c.Delta = strconv.FormatUint(m.Delta.Value, 10)
		c.PerSecond = new(m.PerSecond.Value)
		r.Summary = fmt.Sprintf("%g/s", m.PerSecond.Value)
		if m.BitsPerSecond.State == Present {
			c.BitsPerSecond = new(m.BitsPerSecond.Value)
			r.Summary = fmt.Sprintf("%g bit/s", m.BitsPerSecond.Value)
		}
	}
}
