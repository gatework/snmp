package protocol

import (
	"testing"

	"github.com/gosnmp/gosnmp"

	"github.com/gatework/snmp/internal/model"
)

func TestConvertCounter64(t *testing.T) {
	v, e := Convert(gosnmp.SnmpPDU{Name: ".1.3.6.1", Type: gosnmp.Counter64, Value: uint64(18446744073709551615)})
	if e != nil || v.Value.Kind != model.Unsigned || v.Value.Uint != ^uint64(0) {
		t.Fatal(v, e)
	}
}
func TestConvertMissing(t *testing.T) {
	v, e := Convert(gosnmp.SnmpPDU{Name: ".1.3.6.1", Type: gosnmp.NoSuchInstance})
	if e != nil || v.Value.Kind != model.Missing {
		t.Fatal(v, e)
	}
}

func TestConvertTypes(t *testing.T) {
	for _, tc := range []struct {
		typ     gosnmp.Asn1BER
		payload any
		want    model.Kind
	}{
		{gosnmp.Integer, int(-1), model.Integer},
		{gosnmp.Integer, int32(1), model.Integer},
		{gosnmp.Integer, int64(2), model.Integer},
		{gosnmp.Gauge32, uint(3), model.Unsigned},
		{gosnmp.Counter32, uint32(4), model.Unsigned},
		{gosnmp.OctetString, []byte("ok"), model.Octets},
		{gosnmp.ObjectIdentifier, ".1.3.6", model.ObjectID},
		{gosnmp.IPAddress, "192.0.2.1", model.Address},
		{gosnmp.NoSuchObject, nil, model.Missing},
	} {
		v, e := Convert(gosnmp.SnmpPDU{Name: ".1.3.6.1", Type: tc.typ, Value: tc.payload})
		if e != nil || v.Value.Kind != tc.want || v.Value.BERType != uint8(tc.typ) {
			t.Fatal(tc, v, e)
		}
	}
}
func TestRejectWrongWireValues(t *testing.T) {
	for _, p := range []gosnmp.SnmpPDU{
		{Name: "bad", Type: gosnmp.OctetString, Value: []byte("x")},
		{Name: "1.3.6", Type: gosnmp.OctetString, Value: 7},
		{Name: "1.3.6", Type: gosnmp.Integer, Value: "x"},
		{Name: "1.3.6", Type: gosnmp.Counter32, Value: -1},
		{Name: "1.3.6", Type: gosnmp.ObjectIdentifier, Value: 7},
		{Name: "1.3.6", Type: gosnmp.ObjectIdentifier, Value: "bad"},
		{Name: "1.3.6", Type: gosnmp.IPAddress, Value: "bad"},
		{Name: "1.3.6", Type: gosnmp.IPAddress, Value: 7},
		{Name: "1.3.6", Type: gosnmp.EndOfMibView},
		{Name: "1.3.6", Type: gosnmp.Null},
	} {
		if _, e := Convert(p); e == nil {
			t.Fatal("accepted", p)
		}
	}
}

func TestGaugeWidth(t *testing.T) {
	if _, err := Convert(gosnmp.SnmpPDU{Name: "1.3.6", Type: gosnmp.Gauge32, Value: uint64(1) << 32}); err == nil {
		t.Fatal("overflow")
	}
}
