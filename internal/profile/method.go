package profile

import (
	"fmt"
	"maps"
	"math"
	"reflect"
	"strconv"
	"strings"

	"github.com/gatework/snmp/internal/mib"
	"github.com/gatework/snmp/internal/model"
	"github.com/gatework/snmp/internal/query"
	"github.com/gatework/snmp/internal/schema"
)

// Schema is the canonical type and index space of a business value.
// Index is empty for scalars, "ifIndex" for ports, or the ordered,
// comma-separated list of qualified SMI index names.
type Schema struct {
	Column bool
	Kind   model.Kind
	Index  string
}

// Source is either a named read-only Go algorithm or a qualified leaf.
// IndexBy associates a source row with its interface via a companion
// ifIndex column. Enum projects named integer labels to normalized text.
type Source struct {
	Symbol    model.Symbol      `json:"symbol,omitempty"`
	Algorithm string            `json:"algorithm,omitempty"`
	IndexBy   model.Symbol      `json:"indexBy,omitempty"`
	Enum      map[string]string `json:"enum,omitempty"`
}

// Descriptor is a detached description of a selected method. Rule is the
// matching rule and Origin identifies the declaring template or rule.
type Descriptor struct {
	Name, Rule, Origin               string
	Disabled, Merge, FallbackOnEmpty bool
	Schema                           Schema
	Sources                          []Source
}

type implementation struct {
	Disabled        bool     `json:"disabled"`
	Merge           bool     `json:"merge"`
	FallbackOnEmpty bool     `json:"fallbackOnEmpty"`
	Sources         []Source `json:"sources"`
}

// Method is an immutable read plan with no device data or active session.
type Method struct {
	dir     schema.Catalog
	desc    Descriptor
	sources []boundSource
}

type boundSource struct {
	source  Source
	modules []string
	labels  map[int64]string
}

// Describe returns the selected schema and source order without I/O.
func (m Method) Describe() Descriptor {
	d := m.desc
	for _, s := range m.sources {
		src := s.source
		src.Enum = maps.Clone(src.Enum)
		d.Sources = append(d.Sources, src)
	}
	return d
}

func (c *compiler) method(id, name string, impl implementation) (Method, error) {
	if !methodName.MatchString(name) || impl.Disabled != (len(impl.Sources) == 0) ||
		impl.Merge && impl.FallbackOnEmpty || len(impl.Sources) < 2 && (impl.Merge || impl.FallbackOnEmpty) {
		return Method{}, model.ErrMalformed
	}
	m := Method{dir: c.dir, desc: Descriptor{Name: name, Rule: id, Origin: id,
		Disabled: impl.Disabled, Merge: impl.Merge, FallbackOnEmpty: impl.FallbackOnEmpty}}
	for _, source := range impl.Sources {
		s, typ, err := c.source(source)
		if err != nil {
			return Method{}, err
		}
		if prior, found := c.schemas[name]; found && prior != typ {
			return Method{}, fmt.Errorf("result type %+v incompatible with %+v: %w", typ, prior, schema.ErrConflict)
		}
		c.schemas[name] = typ
		m.desc.Schema = typ
		m.sources = append(m.sources, s)
	}
	return m, nil
}

func (c *compiler) source(src Source) (boundSource, Schema, error) {
	b := boundSource{source: src}
	if src.Algorithm != "" {
		if src.Symbol != "" || src.IndexBy != "" || src.Enum != nil {
			return b, Schema{}, model.ErrMalformed
		}
		typ, ok := c.algorithms[src.Algorithm]
		if !ok || typ.Kind == model.UnknownKind {
			return b, Schema{}, fmt.Errorf("algorithm %q: %w", src.Algorithm, model.ErrUnsupported)
		}
		return b, typ, nil
	}
	if err := query.CheckLeaf(c.dir, src.Symbol, query.Selection{}); err != nil {
		return b, Schema{}, err
	}
	o, _ := c.dir.Lookup(src.Symbol)
	b.modules = []string{o.Module}
	typ := Schema{Column: o.Column, Kind: query.LeafKind(o.Type), Index: indexName(o.Indexes)}
	if src.IndexBy != "" {
		if err := query.CheckLeaf(c.dir, src.IndexBy, query.Selection{}); err != nil {
			return b, Schema{}, err
		}
		via, _ := c.dir.Lookup(src.IndexBy)
		if !o.Column || !via.Column || !reflect.DeepEqual(o.Indexes, via.Indexes) ||
			(via.Type != "INTEGER" && via.Type != "INTEGER32" && via.Type != "UNSIGNED32") {
			return b, Schema{}, fmt.Errorf("%s cannot map %s to ifIndex: %w", src.IndexBy, src.Symbol, model.ErrMalformed)
		}
		b.modules = append(b.modules, via.Module)
		typ.Index = "ifIndex"
	}
	if src.Enum != nil {
		if typ.Kind != model.Integer || len(src.Enum) == 0 {
			return b, Schema{}, model.ErrMalformed
		}
		b.labels = make(map[int64]string, len(src.Enum))
		for label, text := range src.Enum {
			number, ok := o.Enums[label]
			prev, exists := b.labels[number]
			if !ok || text == "" || exists && prev != text {
				return b, Schema{}, fmt.Errorf("%s enum %q: %w", src.Symbol, label, model.ErrMalformed)
			}
			b.labels[number] = text
		}
		typ.Kind = model.Octets
	}
	return b, typ, nil
}

func indexName(indexes []mib.Index) string {
	if len(indexes) == 1 && (indexes[0].Syntax == "InterfaceIndex" ||
		indexes[0].Module == "IF-MIB" && indexes[0].Name == "ifIndex") {
		return "ifIndex"
	}
	names := make([]string, len(indexes))
	for i, index := range indexes {
		names[i] = index.Module + "::" + index.Name
	}
	return strings.Join(names, ",")
}

// Validate checks the selection against every candidate before issuing I/O.
// A mapped port lookup filters the joined rows, never the vendor table suffix.
func (m Method) Validate(sel query.Selection) error {
	if m.desc.Disabled || len(m.sources) == 0 {
		return model.ErrUnsupported
	}
	if sel == (query.Selection{}) {
		return nil
	}
	if !m.desc.Schema.Column || sel.Exact != "" && sel.Prefix != "" {
		return model.ErrMalformed
	}
	if m.desc.Schema.Index == "ifIndex" {
		n, err := strconv.ParseUint(string(sel.Exact), 10, 32)
		if err != nil || n == 0 || n > math.MaxInt32 || !model.ValidIndex(sel.Exact, 1) {
			return model.ErrMalformed
		}
	}
	for _, b := range m.sources {
		s := b.source
		if s.Algorithm != "" {
			if !model.ValidIndex(sel.Exact+sel.Prefix, model.MaxArcs) {
				return model.ErrMalformed
			}
		} else if s.IndexBy == "" {
			if err := query.CheckLeaf(m.dir, s.Symbol, sel); err != nil {
				return err
			}
		}
	}
	return nil
}
