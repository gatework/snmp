package schema

import (
	"math"
	"strings"
	"unicode/utf8"

	"github.com/gatework/snmp/internal/mib"
	"github.com/gatework/snmp/internal/model"
)

// Empty maps and slices are omitted by the compiler and the version
// encoding. Normalize private copies so duplicate checks agree with both.
func canonicalObject(o mib.Object) mib.Object {
	o = mib.Clone(o)
	if len(o.Dependencies) == 0 {
		o.Dependencies = nil
	}
	if len(o.Ranges) == 0 {
		o.Ranges = nil
	}
	if len(o.Enums) == 0 {
		o.Enums = nil
	}
	if len(o.Indexes) == 0 {
		o.Indexes = nil
	}
	for i, p := range o.Indexes {
		if len(p.Ranges) == 0 {
			o.Indexes[i].Ranges = nil
		}
	}
	return o
}

func validate(o mib.Object) error {
	oid, err := model.ParseOID(o.OID)
	if err != nil || string(oid) != o.OID || !identifier(o.Module) || !identifier(o.Name) {
		return model.ErrMalformed
	}
	// Direct Go callers can supply invalid UTF-8. The version encoding
	// would otherwise replace distinct invalid sequences with the same rune.
	for _, value := range []string{o.Entry, o.Table, o.Augments, o.Syntax, o.Type, o.Source, o.Revision, o.SHA256, o.ImportDigest, o.Units, o.DisplayHint} {
		if !utf8.ValidString(value) {
			return model.ErrMalformed
		}
	}
	for _, dep := range o.Dependencies {
		if !identifier(dep) {
			return model.ErrMalformed
		}
	}
	for name := range o.Enums {
		if !utf8.ValidString(name) {
			return model.ErrMalformed
		}
	}
	for _, r := range o.Ranges {
		if r[0] > r[1] {
			return model.ErrMalformed
		}
	}
	if o.Kind == "registration" && !o.Column && o.Access == "" && len(o.Indexes) == 0 {
		return nil
	}
	if !Readable(o) || len(o.Indexes) > model.MaxArcs || o.Column != (len(o.Indexes) > 0) {
		return model.ErrMalformed
	}
	switch o.Type {
	case "INTEGER", "INTEGER32", "TICKS", "UNSIGNED32", "OCTETSTR", "OBJECTID", "IPADDR", "NETADDR", "GAUGE", "COUNTER", "COUNTER64", "BITS", "OPAQUE":
	default:
		return model.ErrUnsupported
	}
	root := strings.Count(o.OID, ".") + 1
	if root >= model.MaxArcs {
		return model.ErrMalformed
	}
	return validateIndex(root, o.Indexes)
}

func identifier(s string) bool {
	return s != "" && utf8.ValidString(s) && !strings.ContainsAny(s, "\x00: \t\r\n")
}

func validateIndex(root int, indexes []mib.Index) error {
	for i, p := range indexes {
		if !identifier(p.Name) || p.Module != "" && !identifier(p.Module) || !utf8.ValidString(p.Syntax) {
			return model.ErrMalformed
		}
		if p.Implied && (i != len(indexes)-1 || p.Type != "OCTETSTR" && p.Type != "OBJECTID") {
			return model.ErrMalformed
		}
		for _, r := range p.Ranges {
			if r[0] > r[1] {
				return model.ErrMalformed
			}
		}
		switch p.Type {
		case "INTEGER", "INTEGER32", "TICKS", "UNSIGNED32", "OCTETSTR", "OBJECTID", "IPADDR", "NETADDR":
		default:
			return model.ErrUnsupported
		}
	}
	if !fitsIndex(root, indexes) {
		return model.ErrMalformed
	}
	return nil
}

// Each complete instance, including the root and all length arcs, must fit
// within the OID limit. Reject only layouts whose minimum already exceeds it.
func fitsIndex(used int, indexes []mib.Index) bool {
	for _, p := range indexes {
		used += minArcs(p)
		if used > model.MaxArcs {
			return false
		}
	}
	return true
}

func minArcs(p mib.Index) int {
	switch p.Type {
	case "IPADDR":
		return 4
	case "NETADDR":
		return 5
	case "INTEGER", "INTEGER32":
		if len(p.Ranges) == 0 {
			return 1
		}
		for _, r := range p.Ranges {
			if r[0] <= math.MaxInt32 {
				return 1
			}
		}
		return model.MaxArcs + 1
	case "OCTETSTR", "OBJECTID":
		size := minSize(p)
		fixed := p.Type == "OCTETSTR" && len(p.Ranges) == 1 && p.Ranges[0][0] == p.Ranges[0][1]
		if !fixed && !p.Implied {
			size++
		}
		return size
	default:
		return 1
	}
}

func minSize(p mib.Index) int {
	var floor uint32
	if p.Type == "OBJECTID" {
		floor = 2
	}
	if len(p.Ranges) == 0 {
		return int(floor)
	}
	// Bound each candidate before converting it to int, including on 32-bit hosts.
	var size uint32 = model.MaxArcs + 1
	for _, r := range p.Ranges {
		if r[1] >= floor {
			size = min(size, max(floor, r[0]))
		}
	}
	return int(size)
}
