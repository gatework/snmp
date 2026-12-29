package switching

import (
	"encoding/binary"

	"github.com/gatework/snmp/internal/model"
)

// BridgeID contains the priority and MAC portions of an STP bridge ID.
type BridgeID struct {
	Priority uint16
	MAC      [6]byte
}

// TreePort is one spanning-tree port in a particular component and instance.
// An MST port number is meaningful only inside its component.
type TreePort struct {
	Key                    model.Index
	Source                 model.Symbol
	Component, Instance    uint32
	Port                   model.BridgePort
	Interface              model.Field[model.IfIndex]
	State, Role, PathCost  model.Field[uint32]
	Root, DesignatedBridge model.Field[BridgeID]
	DesignatedPort         model.Field[uint16]
}

// DecodeBridgeID returns the priority and 48-bit MAC.
func DecodeBridgeID(v model.Value) (BridgeID, error) {
	if v.Kind != model.Octets || len(v.Bytes) != 8 {
		return BridgeID{}, model.ErrMalformed
	}
	return BridgeID{Priority: binary.BigEndian.Uint16(v.Bytes), MAC: [6]byte(v.Bytes[2:])}, nil
}

// DecodePortID interprets the two STP Port Identifier octets in network order.
func DecodePortID(v model.Value) (uint16, error) {
	if v.Kind != model.Octets || len(v.Bytes) != 2 {
		return 0, model.ErrMalformed
	}
	return binary.BigEndian.Uint16(v.Bytes), nil
}

// EdgePort describes the observed operational edge flag for a bridge or CIST.
type EdgePort struct {
	Source      model.Symbol
	Key         model.Index
	Component   model.Field[uint32]
	Port        model.BridgePort
	Interface   model.Field[model.IfIndex]
	Operational model.Field[bool]
}
