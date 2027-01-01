// Package ports defines typed observations for one management scope.
package ports

import (
	"math"

	"github.com/gatework/snmp/internal/model"
)

// Source identifies the original cell behind a port key. A derived key
// comes from a native projection without a single retained raw value.
type Source struct {
	Symbol      model.Symbol
	SourceIndex model.Index
	Derived     bool
}

// Port records ifIndex, the reported names and speed in bit/s.
type Port struct {
	Index                    model.IfIndex
	Name, Alias, Description model.Field[string]

	Speed, HighSpeed model.Field[uint32] // bit/s and Mbit/s respectively
	BPS              model.Field[uint64]
}

// BitRate uses ifHighSpeed only when ifSpeed is saturated.
func BitRate(low, high model.Field[uint32]) model.Field[uint64] {
	if low.State != model.Present {
		return model.Field[uint64]{State: low.State}
	}
	if low.Value != math.MaxUint32 {
		return model.Field[uint64]{Value: uint64(low.Value), State: model.Present}
	}
	if high.State != model.Present {
		return model.Field[uint64]{State: high.State}
	}
	if high.Value == 0 {
		return model.Field[uint64]{State: model.Invalid}
	}
	return model.Field[uint64]{Value: uint64(high.Value) * 1000000, State: model.Present}
}
