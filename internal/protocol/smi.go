package protocol

import (
	"math"

	"github.com/gosnmp/gosnmp"

	"github.com/gatework/snmp/internal/model"
)

// WireType associates an SMI primitive with its BER encoding and decoded kind.
type WireType struct {
	tag  gosnmp.Asn1BER
	kind model.Kind
}

// These are the wire representations accepted by convertParsed. Opaque has
// no lossless representation in model.Value, so reject it before reading.
var wireTypes = map[string]WireType{
	"INTEGER":    {gosnmp.Integer, model.Integer},
	"INTEGER32":  {gosnmp.Integer, model.Integer},
	"UNSIGNED32": {gosnmp.Gauge32, model.Unsigned},
	"GAUGE":      {gosnmp.Gauge32, model.Unsigned},
	"TICKS":      {gosnmp.TimeTicks, model.Unsigned},
	"COUNTER":    {gosnmp.Counter32, model.Unsigned},
	"COUNTER64":  {gosnmp.Counter64, model.Unsigned},
	"IPADDR":     {gosnmp.IPAddress, model.Address},
	"NETADDR":    {gosnmp.IPAddress, model.Address},
	"OBJECTID":   {gosnmp.ObjectIdentifier, model.ObjectID},
	"OCTETSTR":   {gosnmp.OctetString, model.Octets},
	"BITS":       {gosnmp.OctetString, model.Octets},
}

// LookupWireType returns the supported encoding for a compiled SMI type.
func LookupWireType(name string) (WireType, bool) {
	typ, ok := wireTypes[name]
	return typ, ok
}

// Kind identifies the storage shape of a natively decoded value.
func (w WireType) Kind() model.Kind { return w.kind }

// Accepts checks both the storage shape and, if recorded, the original tag.
// Untagged reader values can use either lossless integer representation.
// The original value is retained, including its observed signedness.
func (w WireType) Accepts(v model.Value) bool {
	if w.kind != v.Kind {
		if v.BERType != 0 {
			return false
		}
		if v.Kind == model.Unsigned && w.kind == model.Integer {
			return v.Uint <= math.MaxInt32
		}
		return v.Kind == model.Integer && w.kind == model.Unsigned && v.Int >= 0 &&
			(w.tag == gosnmp.Counter64 || v.Int <= math.MaxUint32)
	}
	if tag := gosnmp.Asn1BER(v.BERType); tag != 0 && tag != w.tag && !(w.tag == gosnmp.Gauge32 && tag == gosnmp.Uinteger32) {
		return false
	}
	switch v.Kind {
	case model.Integer:
		return v.Int >= math.MinInt32 && v.Int <= math.MaxInt32
	case model.Unsigned:
		return w.tag == gosnmp.Counter64 || v.Uint <= math.MaxUint32
	case model.Address:
		return len(v.Bytes) == 4
	case model.ObjectID:
		canonical, err := model.ParseOID(string(v.OID))
		// An untagged recording can contain a textual OID as supplied by
		// its author, including a leading dot. Preserve that raw spelling.
		return err == nil && (v.BERType == 0 || canonical == v.OID)
	case model.Octets:
		return len(v.Bytes) <= math.MaxUint16
	case model.UnknownKind, model.Missing:
		return false
	}
	return false
}

// NoSuchObject identifies the specific GET exception for an unavailable
// object. A missing instance says nothing about its sibling instances.
func NoSuchObject(v model.Value) bool {
	return v.Kind == model.Missing && v.BERType == uint8(gosnmp.NoSuchObject)
}

// NoSuchInstance requires an explicit instance exception, not a generic miss.
func NoSuchInstance(v model.Value) bool {
	return v.Kind == model.Missing && v.BERType == uint8(gosnmp.NoSuchInstance)
}
