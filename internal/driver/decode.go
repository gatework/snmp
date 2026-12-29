package driver

import (
	"net"
	"net/netip"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/gatework/snmp/internal/query"
)

// Text decodes a text cell.
func Text(v Value) (string, error) { return query.Text(v) }

// Uint64 decodes unsigned counters without loss of precision.
func Uint64(v Value) (uint64, error) { return query.Uint64(v) }

// MAC decodes a hardware address.
func MAC(v Value) (net.HardwareAddr, error) { return query.MAC(v) }

// IP decodes a network address.
func IP(v Value) (netip.Addr, error) { return query.IP(v) }

// interfaceText removes control characters from IF-MIB descriptions.
func interfaceText(v Value) (string, error) {
	if v.Kind != Octets || !utf8.Valid(v.Bytes) {
		return "", ErrMalformed
	}
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, string(v.Bytes)), nil
}
