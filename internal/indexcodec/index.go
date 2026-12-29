package indexcodec

import (
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"

	"github.com/gatework/snmp/internal/mib"
	"github.com/gatework/snmp/internal/model"
)

// Part is one decoded INDEX component in its declared order.
type Part struct {
	Name  string
	Value model.Value
}

type component = Component

// Component describes one resolved SMI index part.
type Component struct {
	Name    string
	Type    string
	Syntax  string
	Ranges  [][2]uint32
	Implied bool
}

// Validate checks one complete canonical suffix without retaining field values.
func Validate(column string, index model.Index) error {
	_, err := decode(column, index, false)
	return err
}

// Decode returns ordered components. An unregistered column is unsupported.
func Decode(column string, index model.Index) ([]Part, error) {
	return decode(column, index, true)
}

func decode(column string, index model.Index, emit bool) ([]Part, error) {
	root, err := model.ParseOID(column)
	if err != nil {
		return nil, err
	}
	column = string(root)
	var layout []Component
	for _, o := range mib.LookupOID(column) {
		if !o.Column || len(o.Indexes) == 0 {
			continue
		}
		if layout != nil && !slices.EqualFunc(layout, Layout(o), sameComponent) {
			return nil, model.ErrUnsupported
		}
		layout = Layout(o)
	}
	if len(layout) == 0 {
		return nil, model.ErrUnsupported
	}
	return decodeParts(column, index, layout, emit)
}

// Layout converts a resolved MIB INDEX clause to ordered codec parts.
func Layout(o mib.Object) []Component {
	out := make([]Component, len(o.Indexes))
	for i, p := range o.Indexes {
		out[i] = Component{Name: p.Name, Type: p.Type, Syntax: p.Syntax, Ranges: p.Ranges, Implied: p.Implied}
	}
	return out
}

// ValidateParts checks the entire suffix without allocating decoded values.
func ValidateParts(column string, index model.Index, layout []Component) error {
	_, err := decodeParts(column, index, layout, false)
	return err
}

// DecodeParts uses a supplied schema, including catalog extensions.
func DecodeParts(column string, index model.Index, layout []Component) ([]Part, error) {
	return decodeParts(column, index, layout, true)
}

func decodeParts(column string, index model.Index, layout []Component, emit bool) ([]Part, error) {
	if len(layout) == 0 {
		return nil, model.ErrUnsupported
	}
	remaining := model.MaxArcs - strings.Count(column, ".") - 1
	if remaining <= 0 {
		return nil, model.ErrMalformed
	}
	var arcs [model.MaxArcs]uint32
	n := model.DecodeIndex(arcs[:remaining], index)
	if n == 0 {
		return nil, model.ErrMalformed
	}
	rest := arcs[:n]
	var parts []Part
	if emit {
		parts = make([]Part, 0, len(layout))
	}
	var prev model.Value
	for i, comp := range layout {
		value, used, err := comp.decode(rest, emit)
		if err != nil {
			return nil, fmt.Errorf("indexcodec: %s: %w", comp.Name, err)
		}
		if i > 0 && layout[i-1].Syntax == "InetAddressType" && comp.Syntax == "InetAddress" && !validAddressSize(prev.Int, used-comp.lengthArcs()) {
			return nil, fmt.Errorf("indexcodec: address length: %w", model.ErrMalformed)
		}
		rest = rest[used:]
		if emit {
			parts = append(parts, Part{Name: comp.Name, Value: value})
		}
		prev = value
	}
	if len(rest) != 0 {
		return nil, fmt.Errorf("indexcodec: trailing arcs: %w", model.ErrMalformed)
	}
	return parts, nil
}

func (c component) decode(arcs []uint32, emit bool) (model.Value, int, error) {
	if len(arcs) == 0 && c.Type == "OCTETSTR" && c.Implied && c.inRange(0) {
		return model.Value{Kind: model.Octets}, 0, nil
	}
	if len(arcs) == 0 {
		return model.Value{}, 0, model.ErrMalformed
	}
	n := arcs[0]
	switch c.Type {
	case "INTEGER", "INTEGER32":
		if n > math.MaxInt32 || !c.inRange(n) {
			return model.Value{}, 0, model.ErrMalformed
		}
		return model.Value{Kind: model.Integer, Int: int64(n)}, 1, nil
	case "TICKS", "UNSIGNED32":
		if !c.inRange(n) {
			return model.Value{}, 0, model.ErrMalformed
		}
		return model.Value{Kind: model.Unsigned, Uint: uint64(n)}, 1, nil
	case "IPADDR":
		return octets(arcs, 0, 4, model.Address, emit)
	case "NETADDR":
		// SMIv1 NetworkAddress includes the Internet family tag.
		if n != 1 {
			return model.Value{}, 0, model.ErrMalformed
		}
		return octets(arcs, 1, 4, model.Address, emit)
	case "OCTETSTR", "OBJECTID":
		offset, size := c.size(arcs)
		if size > uint32(len(arcs)-offset) || !c.inRange(size) {
			return model.Value{}, 0, model.ErrMalformed
		}
		if c.Type == "OCTETSTR" {
			return octets(arcs, offset, int(size), model.Octets, emit)
		}
		end := offset + int(size)
		return objectID(arcs[offset:end], end, emit)
	default:
		return model.Value{}, 0, model.ErrUnsupported
	}
}

func (c component) inRange(n uint32) bool {
	for _, r := range c.Ranges {
		if n >= r[0] && n <= r[1] {
			return true
		}
	}
	return len(c.Ranges) == 0
}

func (c component) lengthArcs() int {
	if c.Implied || c.Type == "OCTETSTR" && len(c.Ranges) == 1 && c.Ranges[0][0] == c.Ranges[0][1] {
		return 0
	}
	return 1
}

func (c component) size(arcs []uint32) (int, uint32) {
	if c.Type == "OCTETSTR" && len(c.Ranges) == 1 && c.Ranges[0][0] == c.Ranges[0][1] {
		return 0, c.Ranges[0][0]
	}
	if c.Implied {
		return 0, uint32(len(arcs))
	}
	return 1, arcs[0]
}

func octets(arcs []uint32, offset, size int, kind model.Kind, emit bool) (model.Value, int, error) {
	end := offset + size
	if end > len(arcs) {
		return model.Value{}, 0, model.ErrMalformed
	}
	v := model.Value{Kind: kind}
	if emit {
		v.Bytes = make([]byte, size)
	}
	for i, a := range arcs[offset:end] {
		if a > math.MaxUint8 {
			return model.Value{}, 0, model.ErrMalformed
		}
		if emit {
			v.Bytes[i] = byte(a)
		}
	}
	return v, end, nil
}

func objectID(arcs []uint32, used int, emit bool) (model.Value, int, error) {
	if len(arcs) < 2 || arcs[0] > 2 || arcs[0] < 2 && arcs[1] > 39 {
		return model.Value{}, 0, model.ErrMalformed
	}
	v := model.Value{Kind: model.ObjectID}
	if emit {
		var text []byte
		for i, a := range arcs {
			if i > 0 {
				text = append(text, '.')
			}
			text = strconv.AppendUint(text, uint64(a), 10)
		}
		v.OID = model.OID(text)
	}
	return v, used, nil
}

func validAddressSize(family int64, n int) bool {
	switch family {
	case 0:
		return n == 0
	case 1:
		return n == 4
	case 2:
		return n == 16
	case 3:
		return n == 8
	case 4:
		return n == 20
	case 16:
		return n > 0 && n <= 255
	default:
		return false
	}
}

func sameComponent(a, b Component) bool {
	return a.Name == b.Name && a.Type == b.Type && a.Syntax == b.Syntax && a.Implied == b.Implied && slices.Equal(a.Ranges, b.Ranges)
}
