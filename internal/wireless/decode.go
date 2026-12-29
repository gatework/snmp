package wireless

import (
	"encoding/binary"
	"math"
	"net"

	"github.com/gatework/snmp/internal/indexcodec"
	"github.com/gatework/snmp/internal/model"
	"github.com/gatework/snmp/internal/schema"
)

// Station identifies one association, including a BSSID or SSID if it forms
// part of the table key. Never collapse simultaneous records by station MAC.
type Station struct {
	MAC       net.HardwareAddr
	BSSID     model.Field[net.HardwareAddr]
	Interface model.Field[model.IfIndex]
	SSID      model.Field[[]byte]
}

// StationDecoder compiles the column's qualified MIB index once per query.
func StationDecoder(dir schema.Catalog, symbol model.Symbol) (func(model.Index) (Station, error), error) {
	obj, ok := dir.Lookup(symbol)
	if !ok || !obj.Column || !schema.Readable(obj) {
		return nil, model.ErrUnsupported
	}
	layout := indexcodec.Layout(obj)
	return func(k model.Index) (Station, error) {
		parts, err := indexcodec.DecodeParts(obj.OID, k, layout)
		if err != nil {
			return Station{}, err
		}
		return station(parts)
	}, nil
}

func station(parts []indexcodec.Part) (Station, error) {
	var out Station
	switch {
	case len(parts) == 1:
		out.MAC = parts[0].Value.Bytes
	case len(parts) == 2 && parts[0].Value.Kind == model.Octets:
		out.MAC = parts[0].Value.Bytes
		if len(parts[1].Value.Bytes) != 6 {
			return Station{}, model.ErrMalformed
		}
		out.BSSID = model.Field[net.HardwareAddr]{State: model.Present, Value: parts[1].Value.Bytes}
	case len(parts) == 2 || len(parts) == 3:
		idx := parts[0].Value.Int
		if idx < 1 || idx > math.MaxInt32 {
			return Station{}, model.ErrMalformed
		}
		out.Interface = model.Field[model.IfIndex]{State: model.Present, Value: model.IfIndex(idx)}
		if len(parts) == 3 {
			out.SSID = model.Field[[]byte]{State: model.Present, Value: parts[1].Value.Bytes}
		}
		out.MAC = parts[len(parts)-1].Value.Bytes
	default:
		return Station{}, model.ErrMalformed
	}
	if len(out.MAC) != 6 {
		return Station{}, model.ErrMalformed
	}
	return out, nil
}

// Signed decodes a signed 32-bit signal measurement, including devices that
// encode nonnegative signal values as counters.
func Signed(v model.Value) (int32, error) {
	switch {
	case v.Kind == model.Integer && v.Int >= math.MinInt32 && v.Int <= math.MaxInt32:
		return int32(v.Int), nil
	case v.Kind == model.Unsigned && v.Uint <= math.MaxInt32:
		return int32(v.Uint), nil
	}
	return 0, model.ErrMalformed
}

func lwappRate(v model.Value) ([]uint64, error) {
	if v.Kind != model.Octets || len(v.Bytes) != 2 {
		return nil, model.ErrMalformed
	}
	return []uint64{uint64(binary.BigEndian.Uint16(v.Bytes)) * 1_000_000}, nil
}

func scaledRate(scale uint64) func(model.Value) ([]uint64, error) {
	return func(v model.Value) ([]uint64, error) {
		n, err := Signed(v)
		if err != nil || n < 0 {
			return nil, model.ErrMalformed
		}
		return []uint64{uint64(n) * scale}, nil
	}
}

func arubaRate(v model.Value) ([]uint64, error) {
	// staTransmitRate is an enumeration including the fractional 5.5 Mbps.
	tenths := [...]uint64{0, 10, 20, 55, 60, 90, 110, 120, 180, 240, 360, 480, 540}
	code, err := Signed(v)
	if err != nil || code < 1 || int(code) >= len(tenths) {
		return nil, model.ErrMalformed
	}
	return []uint64{tenths[code] * 100_000}, nil
}

func aironetRates(v model.Value) ([]uint64, error) {
	if v.Kind != model.Octets || len(v.Bytes) == 0 || len(v.Bytes) > 126 {
		return nil, model.ErrMalformed
	}
	out := make([]uint64, len(v.Bytes))
	for i, code := range v.Bytes {
		if code < 2 || code > 127 {
			return nil, model.ErrMalformed
		}
		out[i] = uint64(code) * 500_000
	}
	return out, nil
}

// APKey parses either a six-octet controller AP key or that key extended
// with one CDP device index. The caller has already validated the MIB layout.
func APKey(key model.Index, link bool) ([6]byte, uint32, error) {
	var arcs [7]uint32
	want := 6
	if link {
		want++
	}
	if model.DecodeIndex(arcs[:], key) != want || arcs[6] > math.MaxInt32 {
		return [6]byte{}, 0, model.ErrMalformed
	}
	var mac [6]byte
	for i := range mac {
		if arcs[i] > 255 {
			return [6]byte{}, 0, model.ErrMalformed
		}
		mac[i] = byte(arcs[i])
	}
	return mac, arcs[6], nil
}
