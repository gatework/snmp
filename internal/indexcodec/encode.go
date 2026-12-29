package indexcodec

import (
	"strconv"
	"strings"

	"github.com/gatework/snmp/internal/model"
)

// Encode accepts the parts in INDEX order. Validating the result with the
// decoder also enforces the combined arc and InetAddressType constraints.
func Encode(column string, layout []Component, parts []Part) (model.Index, error) {
	if len(layout) == 0 {
		return "", model.ErrUnsupported
	}
	if len(layout) != len(parts) {
		return "", model.ErrMalformed
	}
	var arcs []string
	for i, c := range layout {
		if c.Name != parts[i].Name {
			return "", model.ErrMalformed
		}
		p, err := c.encode(parts[i].Value)
		if err != nil {
			return "", err
		}
		arcs = append(arcs, p...)
		if len(arcs) > model.MaxArcs {
			return "", model.ErrMalformed
		}
	}
	index := model.Index(strings.Join(arcs, "."))
	if _, err := decodeParts(column, index, layout, false); err != nil {
		return "", err
	}
	return index, nil
}

func (c Component) encode(v model.Value) ([]string, error) {
	switch c.Type {
	case "INTEGER", "INTEGER32":
		if v.Kind == model.Integer && v.Int >= 0 {
			return []string{strconv.FormatInt(v.Int, 10)}, nil
		}
	case "TICKS", "UNSIGNED32":
		if v.Kind == model.Unsigned {
			return []string{strconv.FormatUint(v.Uint, 10)}, nil
		}
	case "OBJECTID":
		if v.Kind != model.ObjectID {
			break
		}
		o, err := model.ParseOID(string(v.OID))
		if err != nil || o != v.OID {
			return nil, model.ErrMalformed
		}
		p := strings.Split(string(o), ".")
		if !c.Implied {
			p = append([]string{strconv.Itoa(len(p))}, p...)
		}
		return p, nil
	case "IPADDR", "NETADDR", "OCTETSTR":
		return c.encodeBytes(v)
	default:
		return nil, model.ErrUnsupported
	}
	return nil, model.ErrMalformed
}

func (c Component) encodeBytes(v model.Value) ([]string, error) {
	n := len(v.Bytes)
	if n > model.MaxArcs {
		return nil, model.ErrMalformed
	}
	var p []string
	if c.Type == "OCTETSTR" {
		if v.Kind != model.Octets || !c.inRange(uint32(n)) {
			return nil, model.ErrMalformed
		}
		fixed := len(c.Ranges) == 1 && c.Ranges[0][0] == c.Ranges[0][1]
		if !c.Implied && !fixed {
			p = append(p, strconv.Itoa(n))
		}
	} else {
		if v.Kind != model.Address || n != 4 {
			return nil, model.ErrMalformed
		}
		if c.Type == "NETADDR" {
			p = append(p, "1")
		}
	}
	for _, b := range v.Bytes {
		p = append(p, strconv.Itoa(int(b)))
	}
	return p, nil
}
