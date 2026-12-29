package protocol

import (
	"bytes"
	"fmt"
	"math"
	"net/netip"

	"github.com/gosnmp/gosnmp"

	"github.com/gatework/snmp/internal/model"
)

// Convert copies a decoded wire value, preserving its BER type.
func Convert(p gosnmp.SnmpPDU) (model.VarBind, error) {
	oid, err := model.ParseOID(p.Name)
	if err != nil {
		return model.VarBind{}, err
	}
	return convertParsed(oid, p)
}

// Walk has already parsed the name to check ordering and column bounds.
func convertParsed(oid model.OID, p gosnmp.SnmpPDU) (model.VarBind, error) {
	var err error
	v := model.Value{BERType: uint8(p.Type)}
	switch p.Type {
	case gosnmp.NoSuchObject, gosnmp.NoSuchInstance:
		v.Kind = model.Missing
	case gosnmp.OctetString:
		b, ok := p.Value.([]byte)
		if !ok {
			return model.VarBind{}, model.ErrMalformed
		}
		v.Kind = model.Octets
		v.Bytes = bytes.Clone(b)
	case gosnmp.Integer:
		v.Kind = model.Integer
		v.Int, err = signedValue(p.Value)
	case gosnmp.Counter32, gosnmp.Counter64, gosnmp.Gauge32, gosnmp.TimeTicks, gosnmp.Uinteger32:
		v.Kind = model.Unsigned
		v.Uint, err = unsignedValue(p.Value, p.Type == gosnmp.Counter64)
	case gosnmp.ObjectIdentifier:
		s, ok := p.Value.(string)
		if !ok {
			return model.VarBind{}, model.ErrMalformed
		}
		v.Kind = model.ObjectID
		v.OID, err = model.ParseOID(s)
	case gosnmp.IPAddress:
		s, ok := p.Value.(string)
		if !ok {
			return model.VarBind{}, model.ErrMalformed
		}
		a, e := netip.ParseAddr(s)
		if e != nil || !a.Is4() {
			return model.VarBind{}, model.ErrMalformed
		}
		v.Kind = model.Address
		v.Bytes = a.AsSlice()
	case gosnmp.EndOfContents, gosnmp.Boolean, gosnmp.BitString, gosnmp.Null, gosnmp.ObjectDescription, gosnmp.Opaque,
		gosnmp.NsapAddress, gosnmp.OpaqueFloat, gosnmp.OpaqueDouble, gosnmp.EndOfMibView:
		return model.VarBind{}, fmt.Errorf("protocol: invalid BER data type %v: %w", p.Type, model.ErrMalformed)
	default:
		return model.VarBind{}, model.ErrMalformed
	}
	if err != nil {
		return model.VarBind{}, err
	}
	return model.VarBind{OID: oid, Value: v}, nil
}

func signedValue(value any) (int64, error) {
	var n int64
	switch x := value.(type) {
	case int:
		n = int64(x)
	case int32:
		n = int64(x)
	case int64:
		n = x
	default:
		return 0, model.ErrMalformed
	}
	if n < math.MinInt32 || n > math.MaxInt32 {
		return 0, model.ErrMalformed
	}
	return n, nil
}

func unsignedValue(value any, wide bool) (uint64, error) {
	var n uint64
	switch x := value.(type) {
	case uint:
		n = uint64(x)
	case uint32:
		n = uint64(x)
	case uint64:
		n = x
	default:
		return 0, model.ErrMalformed
	}
	if !wide && n > math.MaxUint32 {
		return 0, model.ErrMalformed
	}
	return n, nil
}
