package driver

import (
	"math"
	"math/bits"

	"github.com/gatework/snmp/internal/model"
	"github.com/gatework/snmp/internal/neighbors"
	"github.com/gatework/snmp/internal/switching"
)

// IfIndex identifies an interface within a single management context.
type IfIndex = model.IfIndex

// BridgePort identifies a bridge port independently of ifIndex.
type BridgePort = model.BridgePort

// FDBID identifies one filtering database in the current bridge context.
type FDBID = switching.FDBID

// VLANIndex is a VLAN table identity, including local VLANs.
type VLANIndex = switching.VLANIndex

// FDBIndex identifies a MAC with an optional filtering database.
type FDBIndex = switching.FDBIndex

// RemoteIndex represents a versioned LLDP remote entry.
type RemoteIndex = neighbors.RemoteIndex

func indexParts(idx Index, n int) ([]uint32, error) {
	if n < 1 || n > model.MaxArcs || len(idx) > n*11 {
		return nil, ErrMalformed
	}
	arcs := make([]uint32, n)
	if model.DecodeIndex(arcs, idx) != n {
		return nil, ErrMalformed
	}
	return arcs, nil
}

// ParseIfIndex decodes a single positive signed-32-bit interface identifier.
func ParseIfIndex(idx Index) (IfIndex, error) {
	var x [1]uint32
	if model.DecodeIndex(x[:], idx) != 1 || !portNumber(x[0]) {
		return 0, ErrMalformed
	}
	return IfIndex(x[0]), nil
}

// ParseFDBIndex checks all six octets of a Q-BRIDGE index.
func ParseFDBIndex(idx Index) (FDBIndex, error) {
	return switching.ParseFDBIndex(idx, true)
}

// ParseRemoteIndex decodes a v1 or v2 LLDP suffix without losing the agent identifier.
func ParseRemoteIndex(idx Index, v2 bool) (RemoteIndex, error) {
	n := 3
	if v2 {
		n = 4
	}
	var x [4]uint32
	if model.DecodeIndex(x[:], idx) != n {
		return RemoteIndex{}, ErrMalformed
	}
	if x[1] == 0 || x[n-1] == 0 || (v2 && x[1] > math.MaxInt32) {
		return RemoteIndex{}, ErrMalformed
	}
	row := RemoteIndex{TimeMark: x[0], Port: x[1], Remote: x[n-1], V2: v2}
	if v2 {
		row.Agent = x[2]
	}
	return row, nil
}

const maxPortListOctets = 4096

// An omitted octet is not evidence that a port sends tagged traffic.
func portListMember(bitmap []byte, port BridgePort) (Field[bool], error) {
	bit := port - 1
	if port == 0 || len(bitmap) > maxPortListOctets || int(bit/8) >= len(bitmap) {
		return Field[bool]{State: Invalid}, ErrMalformed
	}
	return Field[bool]{State: Present, Value: bitmap[bit/8]&(0x80>>(bit%8)) != 0}, nil
}

// PortList interprets Q-BRIDGE PortList in MSB-first order. The first bit
// names bridge port 1. A bridge port is not an IF-MIB ifIndex.
func PortList(v Value) ([]BridgePort, error) {
	if v.Kind != Octets || len(v.Bytes) > maxPortListOctets {
		return nil, ErrMalformed
	}
	count := 0
	for _, b := range v.Bytes {
		count += bits.OnesCount8(b)
	}
	ports := make([]BridgePort, 0, count)
	for i, b := range v.Bytes {
		for b != 0 {
			bit := bits.LeadingZeros8(b)
			ports = append(ports, BridgePort(i*8+bit+1))
			b &^= 0x80 >> bit
		}
	}
	return ports, nil
}

// FDBVLANs groups dot1qVlanFdbId rows by filtering database ID.
// It accepts local VLAN indexes above 4095 and rejects reserved indexes 0 and 4095.
// The caller must pass a single coherent observation window.
func FDBVLANs(rows map[Index]uint32) (map[FDBID][]VLANIndex, error) {
	return switching.VLANsByDatabase(rows)
}
