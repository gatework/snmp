package snmp

import (
	"fmt"
	"strings"

	"github.com/gatework/snmp/internal/driver"
	"github.com/gatework/snmp/internal/model"
	"github.com/gatework/snmp/internal/query"
	"github.com/gatework/snmp/internal/schema"
)

// Resolve binds a business name, MIB symbol, numeric object or instance
// without I/O. Use a module-qualified name to resolve ambiguity.
func (m Methods) Resolve(name string) (Method, error) {
	return m.Bind(MethodQuery{Name: name})
}

// Bind validates the request against this device's catalog and returns a
// method whose selection cannot be widened or replaced. Binding performs no
// device I/O. The descriptor contains the resolved name and index selection.
func (m Methods) Bind(q MethodQuery) (Method, error) {
	if m.device == nil || !validMethodSelector(q) {
		return Method{}, ErrMalformed
	}
	sel := query.Selection{Exact: q.Exact, Prefix: q.Prefix}
	if numericMethodName(q.Name) {
		oid, err := model.ParseOID(q.Name)
		if err != nil {
			return Method{}, err
		}
		return m.numeric(oid, sel)
	}
	if !validName(q.Name) {
		return Method{}, ErrMalformed
	}
	return m.named(q.Name, sel)
}

// A qualified name selects its own module, including modules beginning
// with a digit. An invalid numeric selector never falls through to business
// method lookup, which could trigger unnecessary identity reads.
func numericMethodName(name string) bool {
	return name != "" && (name[0] == '.' || name[0] >= '0' && name[0] <= '9') && !strings.Contains(name, "::")
}

func directMethodName(name string) bool {
	return strings.Contains(name, "::") || numericMethodName(name)
}

func validMethodQuery(q MethodQuery) bool {
	if !validMethodSelector(q) {
		return false
	}
	if numericMethodName(q.Name) {
		_, err := model.ParseOID(q.Name)
		return err == nil
	}
	return validName(q.Name)
}

func validMethodSelector(q MethodQuery) bool {
	if q.Exact != "" {
		return q.Prefix == "" && model.ValidIndex(q.Exact, model.MaxArcs)
	}
	return q.Prefix == "" || model.ValidIndex(q.Prefix, model.MaxArcs)
}

func (m Methods) numeric(oid OID, sel query.Selection) (Method, error) {
	o, err := schema.NumericDefinition(m.device.Catalog(), oid)
	if err != nil {
		return Method{}, err
	}
	if !schema.Readable(o) {
		return Method{}, fmt.Errorf("%s: %w", oid, ErrUnsupported)
	}
	if string(oid) != o.OID {
		if sel != (query.Selection{}) {
			return Method{}, fmt.Errorf("%s: instance already selected: %w", oid, ErrMalformed)
		}
		// Only a scalar drops the trailing zero. For a column that arc
		// belongs to the INDEX and must pass the column's own validation.
		suffix := string(oid)[len(o.OID)+1:]
		if o.Column {
			sel.Exact = Index(suffix)
		} else if suffix != "0" {
			return Method{}, fmt.Errorf("%s: invalid scalar instance: %w", oid, ErrMalformed)
		}
	}
	return m.native(Symbol(o.Module+"::"+o.Name), sel)
}

func (m Methods) named(name string, sel query.Selection) (Method, error) {
	if strings.Contains(name, "::") {
		return m.native(Symbol(name), sel)
	}
	if strings.Contains(name, ".") {
		desc, err := m.device.engine.Business(name)
		if err != nil {
			return Method{}, fmt.Errorf("%s: %w", name, err)
		}
		if sel != (query.Selection{}) {
			if err := m.device.engine.CheckBusiness(name, sel); err != nil {
				return Method{}, fmt.Errorf("%s: %w", name, err)
			}
		}
		d := MethodDescriptor{
			Name: name, Kind: "business", Schema: desc.Schema, Rule: desc.Rule, Origin: desc.Origin,
			Sources: desc.Sources, Merge: desc.Merge, FallbackOnEmpty: desc.FallbackOnEmpty,
			Exact: sel.Exact, Prefix: sel.Prefix,
		}
		for _, src := range desc.Sources {
			for _, sym := range driver.SourceSymbols(src) {
				if obj, ok := m.device.Catalog().Lookup(sym); ok {
					d.Objects = append(d.Objects, obj)
				}
			}
		}
		return Method{device: m.device, desc: d}, nil
	}
	var found []string
	for _, mod := range m.device.modules() {
		s := Symbol(mod + "::" + name)
		if _, ok := m.device.Catalog().Lookup(s); ok || len(m.device.Catalog().Columns(s)) > 0 {
			found = append(found, string(s))
		}
	}
	switch len(found) {
	case 0:
		return Method{}, fmt.Errorf("%s: %w", name, ErrUnsupported)
	case 1:
		return m.native(Symbol(found[0]), sel)
	default:
		return Method{}, fmt.Errorf("%w: %s", ErrCatalogConflict, strings.Join(found, ", "))
	}
}

func (m Methods) native(sym Symbol, sel query.Selection) (Method, error) {
	dir := m.device.Catalog()
	d := MethodDescriptor{Name: string(sym), Kind: "table", Exact: sel.Exact, Prefix: sel.Prefix}
	var cols []Symbol
	if obj, ok := dir.Lookup(sym); ok {
		d.Kind = obj.Kind
		cols = []Symbol{sym}
	} else {
		cols = dir.Columns(sym)
	}
	if len(cols) == 0 {
		return Method{}, fmt.Errorf("%s: %w", sym, ErrUnsupported)
	}
	for _, s := range cols {
		if err := query.CheckLeaf(dir, s, sel); err != nil {
			return Method{}, err
		}
		obj, _ := dir.Lookup(s)
		d.Objects = append(d.Objects, obj)
		d.Sources = append(d.Sources, MethodSource{Symbol: s})
	}
	first := d.Objects[0]
	d.Schema.Column = first.Column
	if d.Kind != "table" {
		d.Schema.Kind = query.LeafKind(first.Type)
	}
	names := make([]string, len(first.Indexes))
	for i, part := range first.Indexes {
		names[i] = part.Module + "::" + part.Name
	}
	d.Schema.Index = strings.Join(names, ",")
	return Method{device: m.device, desc: d}, nil
}
