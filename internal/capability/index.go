package capability

import (
	"encoding/binary"
	"net/netip"
	"strings"

	"github.com/gatework/snmp/internal/model"
)

// Arcs accepts only canonical instance suffixes bounded by the SNMP OID limit.
func Arcs(s string) ([]uint32, bool) {
	if len(s) > model.MaxArcs*11 {
		return nil, false
	}
	n := strings.Count(s, ".") + 1
	if n > model.MaxArcs {
		return nil, false
	}
	out := make([]uint32, n)
	if model.DecodeIndex(out, model.Index(s)) == 0 {
		return nil, false
	}
	return out, true
}

// Bytes decodes an octet string whose length has already been checked.
func Bytes(arcs []uint32) ([]byte, bool) {
	b := make([]byte, len(arcs))
	for i, n := range arcs {
		if n > 255 {
			return nil, false
		}
		b[i] = byte(n)
	}
	return b, true
}

// Address decodes a single InetAddress, retaining the optional zone index.
// Family and length must agree, even if the suffix is otherwise well formed.
func Address(arcs []uint32) (netip.Addr, uint32, bool) {
	if len(arcs) < 2 || arcs[1] != uint32(len(arcs)-2) {
		return netip.Addr{}, 0, false
	}
	size := map[uint32]uint32{1: 4, 2: 16, 3: 8, 4: 20}[arcs[0]]
	if size == 0 || size != arcs[1] {
		return netip.Addr{}, 0, false
	}
	b, ok := Bytes(arcs[2:])
	if !ok {
		return netip.Addr{}, 0, false
	}
	var zone uint32
	if arcs[0] >= 3 {
		zone = binary.BigEndian.Uint32(b[len(b)-4:])
		b = b[:len(b)-4]
	}
	a, ok := netip.AddrFromSlice(b)
	return a, zone, ok
}

// Path is an inetCidrRouteEntry index. Policy is an OID encoded as arcs.
type Path struct {
	Destination                  netip.Prefix
	NextHop                      netip.Addr
	DestinationZone, NextHopZone uint32
	Policy                       []uint32
}

// Route parses a destination, prefix length, policy OID and next hop. The
// unspecified next hop (unknown/empty) is legal for locally connected routes.
func Route(arcs []uint32) (Path, bool) {
	if len(arcs) < 7 || arcs[1] > 20 {
		return Path{}, false
	}
	end := int(arcs[1]) + 2
	if end+4 > len(arcs) {
		return Path{}, false
	}
	a, zone, ok := Address(arcs[:end])
	if !ok || arcs[end] > uint32(a.BitLen()) {
		return Path{}, false
	}
	path := Path{Destination: netip.PrefixFrom(a, int(arcs[end])), DestinationZone: zone}
	if path.Destination != path.Destination.Masked() {
		return Path{}, false
	}
	n := arcs[end+1]
	rest := arcs[end+2:]
	if n > uint32(len(rest)-2) || n < 2 || rest[0] > 2 || (rest[0] < 2 && rest[1] > 39) {
		return Path{}, false
	}
	path.Policy = rest[:n:n]
	rest = rest[n:]
	if len(rest) == 2 && rest[0] == 0 && rest[1] == 0 {
		return path, true
	}
	path.NextHop, path.NextHopZone, ok = Address(rest)
	return path, ok
}

// Instance decodes a standard length-prefixed name or FRR's unprefixed
// variant with a big-endian packed integer. The caller supplies the number
// of integer fields after the name (0, 1 or 2), and checks known names.
func Instance(arcs []uint32, tail int) (string, []uint32, bool) {
	if len(arcs) == 0 || tail < 0 || tail > 2 {
		return "", nil, false
	}
	if arcs[0] <= 31 {
		if len(arcs) != 1+int(arcs[0])+tail {
			return "", nil, false
		}
		b, ok := Bytes(arcs[1 : len(arcs)-tail])
		return string(b), arcs[len(arcs)-tail:], ok
	}
	end := len(arcs)
	if tail != 0 {
		end -= 3 + tail
	}
	if end <= 0 || end > 31 {
		return "", nil, false
	}
	b, ok := Bytes(arcs[:end])
	if !ok || tail == 0 {
		return string(b), nil, ok
	}
	packed, ok := Bytes(arcs[end : end+4])
	if !ok {
		return "", nil, false
	}
	suffix := []uint32{binary.BigEndian.Uint32(packed)}
	suffix = append(suffix, arcs[end+4:]...)
	return string(b), suffix, true
}
