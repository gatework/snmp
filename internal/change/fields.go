package change

import (
	"bytes"
	"fmt"
	"math"
	"strconv"
	"strings"

	"github.com/gatework/snmp/internal/indexcodec"
	"github.com/gatework/snmp/internal/mib"
	"github.com/gatework/snmp/internal/model"
)

func integer(n int64) model.Value    { return model.Value{Kind: model.Integer, Int: n} }
func unsigned(n int64) model.Value   { return model.Value{Kind: model.Unsigned, Uint: uint64(n)} }
func octets(data []byte) model.Value { return model.Value{Kind: model.Octets, Bytes: data} }
func missing() model.Value           { return model.Value{Kind: model.Missing} }

func equal(a, b model.Value) bool {
	return a.Kind == b.Kind && a.Int == b.Int && a.Uint == b.Uint && a.OID == b.OID && bytes.Equal(a.Bytes, b.Bytes)
}

func compatible(v, wire model.Value) bool {
	if v.Kind == model.Missing {
		return true
	}
	if v.Kind != wire.Kind {
		return false
	}
	if v.BERType == 0 {
		return true
	}
	switch v.Kind {
	case model.Integer:
		return v.BERType == 2
	case model.Octets:
		return v.BERType == 4
	case model.ObjectID:
		return v.BERType == 6
	case model.Unsigned:
		return v.BERType == 0x42 || v.BERType == 0x47
	case model.Address, model.UnknownKind, model.Missing:
		return false
	default:
		return false
	}
}

func number(v model.Value) (int64, error) {
	if v.Kind == model.Integer && v.Int >= 0 && v.Int <= math.MaxInt32 {
		return v.Int, nil
	}
	if v.Kind == model.Unsigned && v.Uint <= math.MaxUint32 {
		return int64(v.Uint), nil
	}
	return 0, model.ErrMalformed
}

func decimal(n int64) string { return strconv.FormatInt(n, 10) }

func positive(s string, maxValue int64) (int64, error) {
	n, err := strconv.ParseInt(s, 10, 32)
	if err != nil || n <= 0 || n > maxValue || decimal(n) != s {
		return 0, ErrInvalid
	}
	return n, nil
}

type binding struct {
	mib.Object
	layout []indexcodec.Component
}

// Resolve symbols only against the built-in MIB directory. A read catalog
// supplied by an application must never be able to grant a SET permission.
func lookup(symbol string) (binding, bool) {
	module, name, ok := strings.Cut(symbol, "::")
	if !ok {
		return binding{}, false
	}
	obj, found := mib.Lookup(module, name)
	if !found || obj.Kind != "column" && obj.Kind != "scalar" {
		return binding{}, false
	}
	if !obj.Column {
		obj.OID += ".0"
	}
	return binding{Object: obj, layout: indexcodec.Layout(obj)}, true
}

func resolve(b binding, index string) (model.OID, error) {
	if b.OID == "" {
		return "", model.ErrUnsupported
	}
	oid := b.OID
	if b.Column {
		if len(b.layout) == 0 || indexcodec.ValidateParts(b.OID, model.Index(index), b.layout) != nil {
			return "", ErrInvalid
		}
		for arc := range strings.SplitSeq(index, ".") {
			if _, err := positive(arc, math.MaxInt32); err != nil {
				return "", err
			}
		}
		oid += "." + index
	} else if index != "" && index != "0" {
		return "", ErrInvalid
	}
	parsed, err := model.ParseOID(oid)
	if err != nil || string(parsed) != oid {
		return "", ErrInvalid
	}
	return parsed, nil
}

func (b binding) permits(n int64) bool {
	if len(b.Enums) > 0 {
		for _, value := range b.Enums {
			if value == n {
				return true
			}
		}
		return false
	}
	for _, bounds := range b.Ranges {
		if n >= bounds[0] && n <= bounds[1] {
			return true
		}
	}
	return len(b.Ranges) == 0
}

// The planner and the destination encoder use the same pinned primitives.
// Counter and TimeTicks values cannot stand in for any of these inputs.
func (b binding) wireKind() model.Kind {
	switch b.Type {
	case "INTEGER", "INTEGER32":
		return model.Integer
	case "UNSIGNED32", "GAUGE", "GAUGE32":
		return model.Unsigned
	case "OCTETSTR":
		return model.Octets
	case "OBJECTID", "OBJID":
		return model.ObjectID
	default:
		return model.UnknownKind
	}
}

// Older recordings without BER metadata continue through the domain's
// normal decoding checks. An explicit tag must match the MIB declaration
// before a lookup row is reduced to its numeric key.
func (b binding) acceptsObservation(v model.Value) bool {
	if v.BERType == 0 {
		return true
	}
	return v.Kind != model.Missing && compatible(v, model.Value{Kind: b.wireKind()})
}

func destination(key, index string, v model.Value) (model.OID, error) {
	b, ok := lookup(key)
	if !ok || (b.Access != "ReadWrite" && b.Access != "Create") {
		return "", model.ErrUnsupported
	}
	var valid bool
	switch v.Kind {
	case model.Integer:
		valid = v.Int >= math.MinInt32 && v.Int <= math.MaxInt32 && b.permits(v.Int)
	case model.Unsigned:
		valid = v.Uint <= math.MaxUint32 && b.permits(int64(v.Uint))
	case model.Octets:
		valid = len(v.Bytes) <= 65535 && b.permits(int64(len(v.Bytes)))
	case model.ObjectID:
		_, err := model.ParseOID(string(v.OID))
		valid = err == nil
	case model.Address, model.UnknownKind, model.Missing:
		valid = false
	}
	if !valid || v.Kind != b.wireKind() || !b.acceptsObservation(v) {
		return "", fmt.Errorf("%w: %s violates %s wire constraints", ErrInvalid, key, b.Type)
	}
	return resolve(b, index)
}
