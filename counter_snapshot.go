package snmp

import (
	"bytes"
	"encoding/json"
	"math"
	"strings"
	"time"
	"unicode"

	"github.com/gatework/snmp/internal/driver"
	"github.com/gatework/snmp/internal/ports"
)

// Counter documents are lossless input to a later comparison. Result pages
// are independent, filtered output and must never be used as this input.
type counterDocument struct {
	Version         int              `json:"version"`
	Device          string           `json:"device_id"`
	Scope           Scope            `json:"scope"`
	Protocol        string           `json:"protocol_context"`
	Started         time.Time        `json:"started_at"`
	Ended           time.Time        `json:"ended_at"`
	StartTicks      Field[uint32]    `json:"start_ticks"`
	EndTicks        Field[uint32]    `json:"end_ticks"`
	Completion      Completion       `json:"completion"`
	IndexCompletion Completion       `json:"index_completion"`
	Ports           []counterPortDoc `json:"ports"`
}

type counterPortDoc struct {
	Index              IfIndex             `json:"if_index"`
	Name               Field[string]       `json:"name"`
	NameAfter          Field[string]       `json:"name_after"`
	Discontinuity      Field[uint32]       `json:"discontinuity"`
	DiscontinuityAfter Field[uint32]       `json:"discontinuity_after"`
	Guard              Completion          `json:"guard_completion"`
	Readings           []counterReadingDoc `json:"readings"`
}

type counterReadingDoc struct {
	Metric     CounterMetric `json:"metric"`
	Source     Symbol        `json:"source"`
	State      State         `json:"state"`
	Completion Completion    `json:"completion"`
	Width      uint8         `json:"width"`
	Value      uint64        `json:"value,string"`
}

// MarshalJSON preserves all guards and raw counters in a versioned document.
// Values are decimal strings so a Counter64 never passes through a float.
func (s CounterSnapshot) MarshalJSON() ([]byte, error) {
	c := s.capture
	doc := counterDocument{
		Version: 1, Device: s.device, Scope: s.scope, Protocol: s.protocol,
		Started: c.Started.UTC(), Ended: c.Ended.UTC(), StartTicks: c.StartTicks, EndTicks: c.EndTicks,
		Completion: c.Completion, IndexCompletion: c.IndexCompletion, Ports: make([]counterPortDoc, len(c.Rows)),
	}
	for i, p := range c.Rows {
		row := counterPortDoc{
			Index: p.Index, Name: p.Name, NameAfter: p.NameAfter, Discontinuity: p.DiscontinuityTicks,
			DiscontinuityAfter: p.DiscontinuityAfter, Guard: p.GuardCompletion, Readings: make([]counterReadingDoc, len(p.Readings)),
		}
		for j, r := range p.Readings {
			row.Readings[j] = counterReadingDoc{Metric: r.Metric, Source: r.Source, State: r.Counter.State, Completion: r.Completion, Width: r.Counter.Value.Width, Value: r.Counter.Value.Value}
		}
		doc.Ports[i] = row
	}
	return json.Marshal(doc)
}

// ParseCounterSnapshot restores a complete, unfiltered document produced by
// json.Marshal. Whitespace may vary. Unknown fields, reordered keys, duplicate
// indices and inconsistent source metadata are rejected. Authenticate stored
// samples at the host boundary before using them for operational decisions.
func ParseCounterSnapshot(data []byte) (CounterSnapshot, error) {
	var d counterDocument
	if json.Unmarshal(data, &d) != nil || !d.valid() {
		return CounterSnapshot{}, ErrMalformed
	}
	c := ports.Capture{Started: d.Started, Ended: d.Ended, StartTicks: d.StartTicks, EndTicks: d.EndTicks,
		Completion: d.Completion, IndexCompletion: d.IndexCompletion, Rows: make([]PortCounters, len(d.Ports))}
	var last IfIndex
	for i, row := range d.Ports {
		p, ok := row.restore(d.Completion)
		if !ok || p.Index <= last {
			return CounterSnapshot{}, ErrMalformed
		}
		last = p.Index
		c.Rows[i] = p
	}
	s := CounterSnapshot{device: d.Device, scope: d.Scope, protocol: d.Protocol, capture: c}
	canonical, err := s.MarshalJSON()
	var compact bytes.Buffer
	if err != nil || json.Compact(&compact, data) != nil || !bytes.Equal(compact.Bytes(), canonical) {
		return CounterSnapshot{}, ErrMalformed
	}
	return s, nil
}

func (d counterDocument) valid() bool {
	if len(d.Ports) > 0 && (d.Completion != Complete && d.Completion != Partial ||
		d.IndexCompletion != Complete && d.IndexCompletion != Partial) {
		return false
	}
	return d.Version == 1 && (d.Device == "" || validName(d.Device)) && (d.Scope == (Scope{}) || validScope(d.Scope)) &&
		(d.Protocol == "" || validName(d.Protocol)) && !d.Ended.Before(d.Started) && d.Completion <= Unsupported &&
		d.IndexCompletion <= Unsupported && (d.Completion != Complete || d.IndexCompletion == Complete) &&
		validCounterField(d.StartTicks) && validCounterField(d.EndTicks)
}

func (r counterReadingDoc) valid(overall Completion) bool {
	if r.State > Invalid || r.State != Present && r.Value != 0 {
		return false
	}
	switch r.Completion {
	case Complete:
		return r.State == Present || r.State == Absent
	case Unsupported:
		return r.State == Unknown
	case Unverified:
		return overall == Partial && r.State == Unknown
	case Partial:
		return overall == Partial
	}
	return false
}

func validCounterField[T comparable](f Field[T]) bool {
	var zero T
	return f.State <= Invalid && (f.State == Present || f.Value == zero)
}

func (row counterPortDoc) restore(overall Completion) (PortCounters, bool) {
	if row.Index == 0 || row.Index > math.MaxInt32 || (row.Guard != Complete && row.Guard != Partial) ||
		!validCounterField(row.Name) || !validCounterField(row.NameAfter) ||
		strings.IndexFunc(row.Name.Value, unicode.IsControl) >= 0 || strings.IndexFunc(row.NameAfter.Value, unicode.IsControl) >= 0 ||
		!validCounterField(row.Discontinuity) || !validCounterField(row.DiscontinuityAfter) {
		return PortCounters{}, false
	}
	p := PortCounters{
		Index: row.Index, Name: row.Name, NameAfter: row.NameAfter, DiscontinuityTicks: row.Discontinuity,
		DiscontinuityAfter: row.DiscontinuityAfter, GuardCompletion: row.Guard, Readings: make([]CounterReading, len(row.Readings)),
	}
	for i, r := range row.Readings {
		if !r.valid(overall) {
			return PortCounters{}, false
		}
		p.Readings[i] = CounterReading{Metric: r.Metric, Source: r.Source, Completion: r.Completion, Counter: Field[Counter]{
			State: r.State, Value: Counter{Width: r.Width, Value: r.Value},
		}}
	}
	return p, driver.ValidCounterSources(p.Readings)
}

// UnmarshalJSON replaces a snapshot only after the complete document validates.
func (s *CounterSnapshot) UnmarshalJSON(data []byte) error {
	if s == nil {
		return ErrMalformed
	}
	next, err := ParseCounterSnapshot(data)
	if err != nil {
		return err
	}
	*s = next
	return nil
}
