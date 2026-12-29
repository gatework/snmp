package snmp

import (
	"context"
	"errors"
	"iter"
	"math"
	"slices"
	"time"

	"github.com/gatework/snmp/internal/ports"
)

// CounterQuery selects native IF-MIB counters. An empty slice requests
// all interfaces. Selected instances never widen into a table walk.
type CounterQuery struct{ Interfaces []IfIndex }

// CounterMetric identifies a direction and quantity, independent of width.
type CounterMetric = ports.CounterMetric

// Counter metrics. Octets are reported as both bytes/s and bits/s.
const (
	InOctets           = ports.InOctets
	OutOctets          = ports.OutOctets
	InUnicast          = ports.InUnicast
	OutUnicast         = ports.OutUnicast
	InMulticast        = ports.InMulticast
	OutMulticast       = ports.OutMulticast
	InBroadcast        = ports.InBroadcast
	OutBroadcast       = ports.OutBroadcast
	InErrors           = ports.InErrors
	OutErrors          = ports.OutErrors
	InDiscards         = ports.InDiscards
	OutDiscards        = ports.OutDiscards
	InUnknownProtocols = ports.InUnknownProtocols
)

// CounterReading is one raw counter with its IF-MIB source and coverage.
type CounterReading = ports.CounterReading

// PortCounters holds the evidence bracketing the readings for one ifIndex.
type PortCounters = ports.PortCounters

// CounterBound gives host-verified per-interface ceilings in each direction.
// A zero ceiling means no reliable bound was supplied.
type CounterBound = ports.CounterBound

// CounterComparison contains paired metrics and the sampling interval.
type CounterComparison = ports.CounterComparison

// CounterDelta retains the raw pair and the reason for an unknown result.
type CounterDelta = ports.CounterDelta

// CounterReason is empty for a valid comparison.
type CounterReason = ports.CounterReason

// Reasons that prevent a reliable rate.
const (
	CounterMissingDevice     = ports.CounterMissingDevice
	CounterClock             = ports.CounterClock
	CounterUptimeMissing     = ports.CounterUptimeMissing
	CounterRestart           = ports.CounterRestart
	CounterUptimeWrap        = ports.CounterUptimeWrap
	CounterPortMissing       = ports.CounterPortMissing
	CounterIdentity          = ports.CounterIdentity
	CounterReset             = ports.CounterReset
	CounterContinuityMissing = ports.CounterContinuityMissing
	CounterSourceChanged     = ports.CounterSourceChanged
	CounterIncomplete        = ports.CounterIncomplete
	CounterUnavailable       = ports.CounterUnavailable
	CounterUnbounded         = ports.CounterUnbounded
	CounterBoundExceeded     = ports.CounterBoundExceeded
	CounterAmbiguousWrap     = ports.CounterAmbiguousWrap
)

// CounterSnapshot owns an observation window for one device and scope.
// Its zero value has no observations. Persist it with json.Marshal.
type CounterSnapshot struct {
	device   string
	scope    Scope
	protocol string
	capture  ports.Capture
}

// DeviceID returns the host-provided asset identifier, if configured.
func (s CounterSnapshot) DeviceID() string { return s.device }

// Scope returns the logical sampling context.
func (s CounterSnapshot) Scope() Scope { return s.scope }

// ProtocolContext returns the non-secret protocol context.
func (s CounterSnapshot) ProtocolContext() string { return s.protocol }

// StartedAt returns the beginning of the sampling window.
func (s CounterSnapshot) StartedAt() time.Time { return s.capture.Started }

// EndedAt returns the end of the sampling window.
func (s CounterSnapshot) EndedAt() time.Time { return s.capture.Ended }

// Uptime returns independent sysUpTime readings surrounding the counters.
func (s CounterSnapshot) Uptime() (Field[uint32], Field[uint32]) {
	return s.capture.StartTicks, s.capture.EndTicks
}

// Completion describes acquisition, independently of comparability.
func (s CounterSnapshot) Completion() Completion { return s.capture.Completion }

// IndexCompletion describes the interface enumeration independently of
// optional columns. An incomplete enumeration prevents rate confirmation.
func (s CounterSnapshot) IndexCompletion() Completion { return s.capture.IndexCompletion }

// Len returns the number of observed ports.
func (s CounterSnapshot) Len() int { return len(s.capture.Rows) }

// All yields detached observations in ascending ifIndex order.
func (s CounterSnapshot) All() iter.Seq[PortCounters] {
	return func(yield func(PortCounters) bool) {
		for _, p := range s.capture.Rows {
			p.Readings = slices.Clone(p.Readings)
			if !yield(p) {
				return
			}
		}
	}
}

// SampleCounters collects a single observation. The host schedules the
// next observation. Use WithDeviceID to identify the same managed asset.
func (p Ports) SampleCounters(ctx context.Context, q CounterQuery) (CounterSnapshot, error) {
	c, err := p.d.engine.CaptureCounters(ctx, q.Interfaces, true)
	return CounterSnapshot{device: p.d.engine.DeviceID, scope: p.d.scope, protocol: p.d.ProtocolContext(), capture: c}, err
}

// ErrCounterScope prevents mixing evidence across devices or contexts.
var ErrCounterScope = errors.New("snmp: counter observations belong to different devices or contexts")

// CompareCounters performs no I/O. Only supply verified ceilings that hold
// for both windows and the entire gap. Inspect each metric's Reason.
// Unavailable evidence is a result, while incompatible scopes are errors.
func CompareCounters(before, after CounterSnapshot, bounds []CounterBound) (CounterComparison, error) {
	limits, err := counterLimits(before, after, bounds)
	if err != nil {
		return CounterComparison{}, err
	}
	return ports.Compare(before.capture, after.capture, limits, before.device != ""), nil
}

func counterLimits(before, after CounterSnapshot, bounds []CounterBound) (map[IfIndex]CounterBound, error) {
	if before.device != after.device || before.scope != after.scope || before.protocol != after.protocol {
		return nil, ErrCounterScope
	}
	limits := make(map[IfIndex]CounterBound, len(bounds))
	for _, v := range bounds {
		if _, found := limits[v.Interface]; found || v.Interface == 0 || v.Interface > math.MaxInt32 {
			return nil, ErrMalformed
		}
		limits[v.Interface] = v
	}
	return limits, nil
}
