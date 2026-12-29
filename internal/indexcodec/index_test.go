package indexcodec_test

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/gatework/snmp/internal/indexcodec"
	"github.com/gatework/snmp/internal/model"
)

const (
	ifName  = "1.3.6.1.2.1.31.1.1.1.1"
	fdb     = "1.3.6.1.2.1.17.7.1.2.2.1.2"
	vrf     = "1.3.6.1.2.1.10.166.11.1.2.2.1.3"
	route   = "1.3.6.1.2.1.4.24.7.1.7"
	address = "1.3.6.1.2.1.4.34.1.3"
	ssid    = "1.3.6.1.4.1.9.9.413.1.1.5.1.1"
)

func TestDecode(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, column string
		index        model.Index
		part         int
		key          string
		want         model.Value
	}{
		{"ifXEntry augments ifEntry", "." + ifName, "42", 0, "ifIndex", model.Value{Kind: model.Integer, Int: 42}},
		{"MAC fixed size", fdb, "7.0.1.2.3.4.255", 1, "dot1qTpFdbAddress", model.Value{Kind: model.Octets, Bytes: []byte{0, 1, 2, 3, 4, 255}}},
		{"maximum unsigned", fdb, "4294967295.0.1.2.3.4.255", 0, "dot1qFdbId", model.Value{Kind: model.Unsigned, Uint: 4294967295}},
		{"VRF length prefix", vrf, "3.114.101.100", 0, "mplsL3VpnVrfName", model.Value{Kind: model.Octets, Bytes: []byte("red")}},
		{"empty VRF", vrf, "0", 0, "mplsL3VpnVrfName", model.Value{Kind: model.Octets}},
		{"IMPLIED consumes all remaining arcs", ssid, "12.3.97.98.99", 1, "cdot11SecAuxSsid", model.Value{Kind: model.Octets, Bytes: []byte{3, 97, 98, 99}}},
		{"zoned IPv4", address, "3.8.192.0.2.1.0.0.0.7", 1, "ipAddressAddr", model.Value{Kind: model.Octets, Bytes: []byte{192, 0, 2, 1, 0, 0, 0, 7}}},
		{"IPv6", address, "2.16.32.1.13.184.0.0.0.0.0.0.0.0.0.0.0.1", 1, "ipAddressAddr", model.Value{Kind: model.Octets, Bytes: []byte{32, 1, 13, 184, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}}},
		{"IPv4 with no length prefix", "1.3.6.1.2.1.4.20.1.1", "192.0.2.1", 0, "ipAdEntAddr", model.Value{Kind: model.Address, Bytes: []byte{192, 0, 2, 1}}},
		{"network address with family tag", "1.3.6.1.2.1.3.1.1.1", "10.1.192.0.2.1", 1, "atNetAddress", model.Value{Kind: model.Address, Bytes: []byte{192, 0, 2, 1}}},
		{"OID followed by next hop", route, "1.4.192.0.2.0.24.2.0.0.1.4.192.0.2.1", 3, "inetCidrRoutePolicy", model.Value{Kind: model.ObjectID, OID: "0.0"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			parts, err := indexcodec.Decode(tc.column, tc.index)
			if err != nil || len(parts) <= tc.part {
				t.Fatal(parts, err)
			}
			if err := indexcodec.Validate(tc.column, tc.index); err != nil {
				t.Fatal(err)
			}
			got := parts[tc.part].Value
			w := tc.want
			if parts[tc.part].Name != tc.key || got.Kind != w.Kind || got.OID != w.OID || got.Uint != w.Uint || got.Int != w.Int || !bytes.Equal(got.Bytes, w.Bytes) {
				t.Fatal(parts)
			}
		})
	}
}

func TestValidate(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, column string
		index        model.Index
	}{
		{"empty", ifName, ""}, {"zero", ifName, "0"}, {"bad digit", ifName, "1x"}, {"leading zero", ifName, "01"},
		{"overflows positive signed value", ifName, "2147483648"}, {"trailing data", ifName, "1.2"},
		{"truncated MAC", fdb, "7.1.2.3.4.5"}, {"oversized byte", fdb, "7.0.1.2.3.4.256"},
		{"truncated VRF", vrf, "3.65.66"}, {"oversized length", vrf, "4294967295.1"}, {"overflow", vrf, "4294967296"},
		{"missing IMPLIED", ssid, "12"}, {"violates SIZE", ssid, "12" + model.Index(strings.Repeat(".32", 33))},
		{"too many arcs", ssid, "12" + model.Index(strings.Repeat(".1", 128))},
		{"short address", address, "1.3.192.0.2"}, {"family mismatch", address, "2.4.192.0.2.1"},
		{"bad embedded object ID", route, "1.4.192.0.2.0.24.2.0.41.1.4.192.0.2.1"},
		{"NetworkAddress tag", "1.3.6.1.2.1.3.1.1.1", "10.2.192.0.2.1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if err := indexcodec.Validate(tc.column, tc.index); !errors.Is(err, model.ErrMalformed) {
				t.Fatal(err)
			}
			if parts, err := indexcodec.Decode(tc.column, tc.index); !errors.Is(err, model.ErrMalformed) || parts != nil {
				t.Fatal(parts, err)
			}
		})
	}
	if err := indexcodec.Validate("1.3.6", "1"); !errors.Is(err, model.ErrUnsupported) {
		t.Fatal(err)
	}
	if err := indexcodec.Validate("bad", "1"); !errors.Is(err, model.ErrInvalidOID) {
		t.Fatal(err)
	}
}

func FuzzDecode(f *testing.F) {
	roots := []string{ifName, fdb, vrf, route, address, ssid}
	for i, s := range []string{"42", "7.0.1.2.3.4.255", "0", "1.4.192.0.2.0.24.2.0.0.1.4.192.0.2.1", "1.4.192.0.2.1", "42.1.4"} {
		f.Add(uint8(i), s)
	}
	f.Fuzz(func(t *testing.T, which uint8, s string) {
		oid := roots[int(which)%len(roots)]
		index := model.Index(s)
		parts, err := indexcodec.Decode(oid, index)
		if (err == nil) != (len(parts) > 0) || (err == nil) != (indexcodec.Validate(oid, index) == nil) {
			t.Fatal("inconsistent decoding")
		}
	})
}

func BenchmarkValidate(b *testing.B) {
	b.ReportAllocs()
	for b.Loop() {
		if err := indexcodec.Validate(fdb, "7.0.1.2.3.4.255"); err != nil {
			b.Fatal(err)
		}
	}
}
