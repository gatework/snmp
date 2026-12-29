package mibcompile

import (
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"

	smi "github.com/golangsnmp/gomib/mib"

	"github.com/gatework/snmp/internal/mib"
)

var accessNames = map[smi.Access]string{
	smi.AccessNotAccessible:       "NoAccess",
	smi.AccessAccessibleForNotify: "Notify",
	smi.AccessReadOnly:            "ReadOnly",
	smi.AccessReadWrite:           "ReadWrite",
	smi.AccessReadCreate:          "Create",
	smi.AccessWriteOnly:           "WriteOnly",
}

var baseTypes = map[smi.BaseType]string{
	smi.BaseInteger32:        "INTEGER32",
	smi.BaseUnsigned32:       "UNSIGNED32",
	smi.BaseCounter32:        "COUNTER",
	smi.BaseCounter64:        "COUNTER64",
	smi.BaseGauge32:          "GAUGE",
	smi.BaseTimeTicks:        "TICKS",
	smi.BaseIpAddress:        "IPADDR",
	smi.BaseOctetString:      "OCTETSTR",
	smi.BaseObjectIdentifier: "OBJECTID",
	smi.BaseBits:             "BITS",
	smi.BaseOpaque:           "OPAQUE",
}

func wireType(o *smi.Object) (string, string) {
	t := o.Type()
	if t == nil {
		return "", ""
	}
	typ := baseTypes[t.EffectiveBase()]
	name := t.Name()
	if name == "NetworkAddress" {
		typ = "NETADDR"
	}
	if typ == "INTEGER32" {
		seen := make(map[*smi.Type]bool)
		for p := t; p != nil; p = p.Parent() {
			if seen[p] {
				return "", name
			}
			seen[p] = true
			if p.Name() == "INTEGER" {
				typ = "INTEGER"
				break
			}
			if p.Name() == "Integer32" {
				break
			}
		}
	}
	return typ, name
}

func bounds(o *smi.Object) ([][2]int64, error) {
	list := o.EffectiveRanges()
	if o.EffectiveSizesConstrained() {
		list = o.EffectiveSizes()
	}
	if len(list) == 0 && (o.EffectiveRangesConstrained() || o.EffectiveSizesConstrained()) {
		return nil, errors.New("empty constraint")
	}
	var result [][2]int64
	for _, r := range list {
		lo, a := r.Min.AsInt64()
		hi, b := r.Max.AsInt64()
		if !a || !b || lo > hi {
			if o.Type().EffectiveBase() == smi.BaseCounter64 && a && lo == 0 {
				if u, ok := r.Max.AsUint64(); ok && u == math.MaxUint64 {
					continue
				}
			}
			return nil, fmt.Errorf("unrepresentable range %s", r.String())
		}
		result = append(result, [2]int64{lo, hi})
	}
	return result, nil
}

func indexPart(x smi.IndexEntry) (mib.Index, error) {
	o := x.Object
	if o == nil || o.Module() == nil {
		return mib.Index{}, fmt.Errorf("unresolved INDEX %s", x.TypeName)
	}
	typ, syntax := wireType(o)
	r := mib.Index{Module: o.Module().Name(), Name: o.Name(), Type: typ, Syntax: syntax, Implied: x.Implied}
	switch typ {
	case "INTEGER", "INTEGER32", "UNSIGNED32", "OCTETSTR", "IPADDR", "NETADDR", "TICKS", "OBJECTID":
	default:
		return r, fmt.Errorf("unsupported INDEX type %s for %s", typ, o.Name())
	}
	if x.Implied && typ != "OCTETSTR" && typ != "OBJECTID" {
		return r, errors.New("invalid IMPLIED type")
	}
	b, err := bounds(o)
	if err != nil {
		return r, err
	}
	for _, pair := range b {
		if pair[1] < 0 {
			continue
		}
		if pair[1] > math.MaxUint32 {
			return r, errors.New("INDEX range exceeds an arc")
		}
		r.Ranges = append(r.Ranges, [2]uint32{uint32(max(pair[0], 0)), uint32(pair[1])})
	}
	if len(b) > 0 && len(r.Ranges) == 0 {
		return r, errors.New("INDEX has no nonnegative values")
	}
	return r, nil
}

func leaf(o *smi.Object, all map[string]declarations) (mib.Object, error) {
	r := mib.Object{Module: o.Module().Name(), Name: o.Name(), OID: o.OID().String(), Kind: "scalar", Column: o.IsColumn(), Access: accessNames[o.Access()]}
	r.Units, r.DisplayHint = o.Units(), o.EffectiveDisplayHint()
	r.Type, r.Syntax = wireType(o)
	if r.Type == "" || r.Access == "" {
		return r, errors.New("unknown SYNTAX or MAX-ACCESS")
	}
	var err error
	r.Ranges, err = bounds(o)
	if err != nil {
		return r, err
	}
	named := o.EffectiveEnums()
	if len(named) == 0 {
		named = o.EffectiveBits()
	}
	if len(named) > 0 {
		r.Enums = map[string]int64{}
		for _, v := range named {
			if old, ok := r.Enums[v.Label]; ok && old != v.Value {
				return r, errors.New("conflicting enum labels")
			}
			r.Enums[v.Label] = v.Value
		}
	}
	if !r.Column {
		return r, nil
	}
	r.Kind = "column"
	row := o.Row()
	if row == nil || row.Module() == nil {
		return r, errors.New("column without row")
	}
	table := o.Table()
	if !declaredParent(o, row, all) || !declaredParent(row, table, all) {
		return r, errors.New("unverified column parent")
	}
	r.Entry = qualified(row)
	r.Table = qualified(table)
	if a := row.Augments(); a != nil {
		r.Augments = qualified(a)
	}
	indexes := o.EffectiveIndexes()
	if len(indexes) == 0 {
		return r, errors.New("missing INDEX or AUGMENTS")
	}
	if err = checkIndex(row, all, indexes); err != nil {
		return r, err
	}
	for i, x := range indexes {
		if x.Implied && i != len(indexes)-1 {
			return r, errors.New("non-terminal IMPLIED")
		}
		p, err := indexPart(x)
		if err != nil {
			return r, err
		}
		r.Indexes = append(r.Indexes, p)
	}
	return r, nil
}

func extract(mod *smi.Module, d *Report, all map[string]declarations) []mib.Object {
	var out []mib.Object
	info := all[mod.Name()]
	seen := make(map[string]bool)
	for name, count := range info.occurrences {
		if count > 1 {
			seen[name] = true
			d.warn(mod.Name(), name, "duplicate definition")
		}
	}
	for _, o := range mod.Objects() {
		if !o.IsColumn() && !o.IsScalar() {
			continue
		}
		if seen[o.Name()] {
			continue
		}
		r, err := leaf(o, all)
		if err != nil {
			d.warn(mod.Name(), o.Name(), err.Error())
			continue
		}
		seen[r.Name] = true
		out = append(out, r)
	}
	for _, name := range info.registrations {
		n := mod.Node(name)
		if first := info.aliases[name]; n == nil && first != "" && info.occurrences[first] == 1 {
			n = mod.Node(first)
			d.warn(mod.Name(), name, "registration alias of "+first)
		}
		if n == nil || mod.Object(name) != nil || seen[name] || n.Kind() != smi.KindNode || len(n.OID()) < 2 {
			continue
		}
		seen[name] = true
		out = append(out, mib.Object{Module: mod.Name(), Name: name, OID: n.OID().String(), Kind: "registration"})
	}
	slices.SortFunc(out, func(a, b mib.Object) int { return strings.Compare(a.Name, b.Name) })
	return out
}
