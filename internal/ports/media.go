// Package ports models interface identities and measured port characteristics.
package ports

import (
	"strconv"
	"strings"

	"github.com/gatework/snmp/internal/model"
)

// MAUIndex is a medium attachment unit number within an interface.
type MAUIndex = model.MAUIndex

// MediaKey is the complete index of one MAU-MIB attachment unit.
type MediaKey struct {
	Interface model.IfIndex
	Index     MAUIndex
}

// Duplex is a transmission mode.
type Duplex = model.Duplex

// MediaType keeps the MAU identifier even for unrecognized future types.
// Speed is the nominal, symmetric bit rate for this MAU type.
type MediaType struct {
	Type   model.OID
	Speed  model.Field[uint64]
	Duplex model.Field[Duplex]
}

// Media describes a single MAU. Auto-negotiation does not erase its configured default.
type Media struct {
	Key                MediaKey
	Active, Configured model.Field[MediaType]
	AutoNegotiation    model.Field[bool]
	Advertised         model.Field[uint32]
}

// StackLink is one active IF-MIB stack relationship.
type StackLink struct {
	Higher, Lower model.IfIndex
}

// Type decodes IANA-MAU-MIB dot3MauType identifiers with a known symmetric
// rate. Asymmetric and unknown types retain their OID without a guessed speed.
func Type(oid model.OID) MediaType {
	v := MediaType{Type: oid}
	tail, ok := strings.CutPrefix(string(oid), "1.3.6.1.2.1.26.4.")
	if !ok {
		return v
	}
	n, err := strconv.ParseUint(tail, 10, 32)
	if err != nil {
		return v
	}
	var mbps uint64
	switch {
	case n == 2, n >= 4 && n <= 13:
		mbps = 10
	case n >= 14 && n <= 20, n >= 44 && n <= 46:
		mbps = 100
	case n >= 21 && n <= 30, n >= 47 && n <= 53, n == 56, n >= 79 && n <= 83:
		mbps = 1000
	case n >= 31 && n <= 41, n == 54, n == 55, n == 57, n == 58, n >= 65 && n <= 69, n == 86, n == 87:
		mbps = 10000
	case n >= 88 && n <= 94:
		mbps = 25000
	case n >= 70 && n <= 74, n >= 95 && n <= 97:
		mbps = 40000
	case n >= 75 && n <= 78, n >= 98 && n <= 102:
		mbps = 100000
	}
	if mbps != 0 {
		v.Speed = model.Field[uint64]{State: model.Present, Value: mbps * 1_000_000}
	}
	switch n {
	case 10, 12, 15, 17, 19, 21, 23, 25, 27, 29:
		v.Duplex = model.Field[Duplex]{State: model.Present, Value: "half"}
	case 11, 13, 16, 18, 20, 22, 24, 26, 28, 30:
		v.Duplex = model.Field[Duplex]{State: model.Present, Value: "full"}
	}
	return v
}
