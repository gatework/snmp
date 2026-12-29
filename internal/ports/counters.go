package ports

import (
	"time"

	"github.com/gatework/snmp/internal/model"
)

// CounterMetric identifies a direction and quantity, independent of width.
type CounterMetric string

// IF-MIB quantities kept separate to avoid counting a failed packet twice.
const (
	InOctets           CounterMetric = "in_octets"
	OutOctets          CounterMetric = "out_octets"
	InUnicast          CounterMetric = "in_unicast"
	OutUnicast         CounterMetric = "out_unicast"
	InBroadcast        CounterMetric = "in_broadcast"
	OutBroadcast       CounterMetric = "out_broadcast"
	InMulticast        CounterMetric = "in_multicast"
	OutMulticast       CounterMetric = "out_multicast"
	InErrors           CounterMetric = "in_errors"
	OutErrors          CounterMetric = "out_errors"
	InDiscards         CounterMetric = "in_discards"
	OutDiscards        CounterMetric = "out_discards"
	InUnknownProtocols CounterMetric = "in_unknown_protocols"
)

// CounterReading records the chosen column and its own coverage.
type CounterReading struct {
	Metric     CounterMetric
	Source     model.Symbol
	Counter    model.Field[Counter]
	Completion model.Completion
}

// PortCounters retains both identity and discontinuity checks surrounding
// the counter reads. Name is the native ifName, independent of display rules.
type PortCounters struct {
	Index                                  model.IfIndex
	Name, NameAfter                        model.Field[string]
	DiscontinuityTicks, DiscontinuityAfter model.Field[uint32]
	GuardCompletion                        model.Completion
	Readings                               []CounterReading
}

// Capture is a transport-free window of observations in interface order.
type Capture struct {
	Started, Ended              time.Time
	StartTicks, EndTicks        model.Field[uint32]
	Completion, IndexCompletion model.Completion
	Rows                        []PortCounters
}

// Legacy projects the original raw API from the same validated readings.
func (p PortCounters) Legacy() InterfaceCounters {
	row := InterfaceCounters{Index: p.Index, DiscontinuityTicks: p.DiscontinuityTicks}
	for _, v := range p.Readings {
		x := v.Counter
		switch v.Metric {
		case InOctets:
			row.In.Octets = x
		case OutOctets:
			row.Out.Octets = x
		case InUnicast:
			row.In.Unicast = x
		case OutUnicast:
			row.Out.Unicast = x
		case InBroadcast:
			row.In.Broadcast = x
		case OutBroadcast:
			row.Out.Broadcast = x
		case InMulticast:
			row.In.Multicast = x
		case OutMulticast:
			row.Out.Multicast = x
		case InErrors:
			row.In.Errors = smallCounter(x)
		case OutErrors:
			row.Out.Errors = smallCounter(x)
		case InDiscards:
			row.In.Discards = smallCounter(x)
		case OutDiscards:
			row.Out.Discards = smallCounter(x)
		case InUnknownProtocols:
			row.UnknownProtocols = smallCounter(x)
		}
	}
	return row
}

func smallCounter(c model.Field[Counter]) model.Field[uint32] {
	if c.Value.Value > 1<<32-1 {
		return model.Field[uint32]{State: model.Invalid}
	}
	return model.Field[uint32]{State: c.State, Value: uint32(c.Value.Value)}
}
