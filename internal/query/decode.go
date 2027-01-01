package query

import (
	"net"
	"net/netip"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/gatework/snmp/internal/model"
)

// Text decodes UTF-8 octets and substitutes spaces for control characters.
func Text(v model.Value) (string, error) {
	s, err := RawText(v)
	return DisplayText(s), err
}

// RawText validates text without changing its identity for exact matching.
func RawText(v model.Value) (string, error) {
	if v.Kind != model.Octets || !utf8.Valid(v.Bytes) {
		return "", model.ErrMalformed
	}
	return string(v.Bytes), nil
}

// DisplayText replaces control characters in previously validated text.
func DisplayText(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, s)
}

// Uint64 accepts unsigned values and nonnegative integers without a floating point conversion.
func Uint64(v model.Value) (uint64, error) {
	if v.Kind == model.Unsigned {
		return v.Uint, nil
	}
	if v.Kind == model.Integer && v.Int >= 0 {
		return uint64(v.Int), nil
	}
	return 0, model.ErrMalformed
}

// MAC decodes a six-octet address into an independent byte slice.
func MAC(v model.Value) (net.HardwareAddr, error) {
	if v.Kind != model.Octets || len(v.Bytes) != 6 {
		return nil, model.ErrMalformed
	}
	return net.HardwareAddr(append([]byte(nil), v.Bytes...)), nil
}

// IP decodes either a four-octet or a sixteen-octet address.
func IP(v model.Value) (netip.Addr, error) {
	if v.Kind != model.Octets && v.Kind != model.Address {
		return netip.Addr{}, model.ErrMalformed
	}
	a, ok := netip.AddrFromSlice(v.Bytes)
	if !ok {
		return netip.Addr{}, model.ErrMalformed
	}
	return a, nil
}
