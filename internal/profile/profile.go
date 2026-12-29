// Package profile binds read-only business methods to a device's observed
// identity. A rule cannot change the native driver, authorize writes or open
// another management scope.
package profile

import (
	"cmp"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"maps"
	"slices"

	"github.com/gatework/snmp/internal/identify"
	"github.com/gatework/snmp/internal/model"
	"github.com/gatework/snmp/internal/schema"
)

// Rules contains validated, immutable method implementations in increasing
// precedence. Only an explicit discovery should use Bind.
type Rules struct {
	layers []layer
}

// A View is an immutable selection of methods and enabled module names.
type View struct {
	methods   map[string]Method
	modules   []string
	providers map[string]string
}

func newView() View {
	return View{methods: make(map[string]Method), providers: make(map[string]string)}
}

// Names lists all selected business names, including explicit disables.
func (v View) Names() []string { return slices.Sorted(maps.Keys(v.methods)) }

// Modules returns MIBs used by selected sources and the rule's explicit imports.
func (v View) Modules() []string { return slices.Clone(v.modules) }

// Lookup distinguishes an explicit disable from an unconfigured method.
func (v View) Lookup(name string) (Method, bool) {
	m, ok := v.methods[name]
	return m, ok
}

// Bind selects matching layers, never modifying the client's physical identity.
// Ambiguous overrides are rejected during compilation, independent of file order.
func (r *Rules) Bind(driver string, id identify.Identity, version string) (View, error) {
	var p identify.Platform
	p.Driver = driver
	if version != "" {
		p.Version = model.Field[string]{State: model.Present, Value: version}
	}
	return r.BindPlatform(p, id)
}

// BindPlatform combines the observed identity with local product inference.
// Rules cannot influence the evidence used to select other rules.
func (r *Rules) BindPlatform(p identify.Platform, id identify.Identity) (View, error) {
	if r == nil {
		return View{}, nil
	}
	v := newView()
	for _, l := range r.layers {
		if !l.match.test(p, id) {
			continue
		}
		for name, method := range l.methods {
			method.desc.Rule = l.id
			v.methods[name] = method
		}
		maps.Copy(v.providers, l.providers)
		v.modules = append(v.modules, l.modules...)
	}
	for _, method := range v.methods {
		for _, src := range method.sources {
			v.modules = append(v.modules, src.modules...)
		}
	}
	slices.Sort(v.modules)
	v.modules = slices.Compact(v.modules)
	return v, nil
}

type document struct {
	Version int          `json:"version"`
	Rules   []definition `json:"rules"`
}

type definition struct {
	ID        string                    `json:"id"`
	Match     *predicate                `json:"match"`
	Extends   []string                  `json:"extends"`
	Layer     string                    `json:"layer"`
	Priority  int                       `json:"priority"`
	Modules   []string                  `json:"modules"`
	Providers map[string]string         `json:"providers"`
	Methods   map[string]implementation `json:"methods"`
}

type layer struct {
	View
	id              string
	order, priority int
	match           matcher
}

type compiler struct {
	dir        schema.Catalog
	algorithms map[string]Schema
	schemas    map[string]Schema
	defs       map[string]definition
	compiled   map[string]View
	active     map[string]bool
	modules    map[string]bool
	drivers    []string
}

// Compile validates all rules and inherited templates before exposing any
// methods. algorithms limits built-in callbacks and protects their result types.
// An omitted rule file leaves the native methods in place.
func Compile(data []byte, dir schema.Catalog, algorithms map[string]Schema, reserved ...string) (*Rules, error) {
	if len(data) == 0 {
		return &Rules{}, nil
	}
	var doc document
	nonNull := json.UnmarshalFromFunc(func(d *jsontext.Decoder, _ any) error {
		if d.PeekKind() == 'n' {
			return model.ErrMalformed
		}
		return errors.ErrUnsupported
	})
	if err := json.Unmarshal(data, &doc, json.RejectUnknownMembers(true), json.WithUnmarshalers(nonNull)); err != nil {
		return nil, fmt.Errorf("device rules: %w: %w", model.ErrMalformed, err)
	}
	if doc.Version != 1 || doc.Rules == nil {
		return nil, fmt.Errorf("expected version 1 and rules: %w", model.ErrMalformed)
	}
	c := compiler{
		dir: dir, algorithms: algorithms, schemas: map[string]Schema{},
		defs: map[string]definition{}, compiled: map[string]View{}, active: map[string]bool{},
		modules: map[string]bool{}, drivers: identify.Drivers(),
	}
	for name, typ := range algorithms {
		if typ.Kind != model.UnknownKind {
			c.schemas[name] = typ
		}
	}
	for _, name := range dir.Modules() {
		c.modules[name] = true
	}
	for _, d := range doc.Rules {
		for _, name := range reserved {
			if _, replaces := d.Methods[name]; replaces {
				return nil, fmt.Errorf("native projection %s: %w", name, schema.ErrConflict)
			}
		}
		if !identifier.MatchString(d.ID) || c.defs[d.ID].ID != "" {
			return nil, fmt.Errorf("invalid or duplicate rule %q: %w", d.ID, model.ErrMalformed)
		}
		c.defs[d.ID] = d
	}
	return c.compileLayers(doc.Rules)
}

func (c *compiler) compileLayers(defs []definition) (*Rules, error) {
	r := &Rules{}
	for _, d := range defs {
		view, err := c.resolve(d.ID)
		if err != nil {
			return nil, fmt.Errorf("rule %q: %w", d.ID, err)
		}
		if d.Match == nil {
			if d.Priority != 0 || d.Layer != "" {
				return nil, fmt.Errorf("template %q cannot specify precedence: %w", d.ID, model.ErrMalformed)
			}
			continue
		}
		l, err := compileLayer(d, view)
		if err != nil {
			return nil, fmt.Errorf("rule %q: %w", d.ID, err)
		}
		r.layers = append(r.layers, l)
	}
	slices.SortFunc(r.layers, func(a, b layer) int {
		return cmp.Or(cmp.Compare(a.order, b.order), cmp.Compare(a.priority, b.priority), cmp.Compare(a.id, b.id))
	})
	if err := checkConflicts(r.layers); err != nil {
		return nil, err
	}
	return r, nil
}

func (c *compiler) resolve(id string) (View, error) {
	if v, ok := c.compiled[id]; ok {
		return v, nil
	}
	if c.active[id] {
		return View{}, fmt.Errorf("inheritance cycle at %q: %w", id, model.ErrMalformed)
	}
	c.active[id] = true
	defer delete(c.active, id)
	d := c.defs[id]
	v := newView()
	for _, name := range d.Modules {
		if !c.modules[name] {
			return View{}, fmt.Errorf("module %q: %w", name, model.ErrUnsupported)
		}
		v.modules = append(v.modules, name)
	}
	if err := c.providers(d, &v); err != nil {
		return View{}, err
	}
	if err := c.inherit(d, &v); err != nil {
		return View{}, err
	}
	for _, name := range slices.Sorted(maps.Keys(d.Methods)) {
		m, err := c.method(d.ID, name, d.Methods[name])
		if err != nil {
			return View{}, fmt.Errorf("method %q: %w", name, err)
		}
		v.methods[name] = m
	}
	slices.Sort(v.modules)
	v.modules = slices.Compact(v.modules)
	c.compiled[id] = v
	return v, nil
}

// Only unconditionally reusable templates may be inherited. Conditional
// device-specific methods must go through their own match predicates.
func (c *compiler) inherit(d definition, v *View) error {
	for _, parent := range d.Extends {
		p, ok := c.defs[parent]
		if !ok || p.Match != nil {
			return fmt.Errorf("not a template %q: %w", parent, model.ErrMalformed)
		}
		base, err := c.resolve(parent)
		if err != nil {
			return err
		}
		if err := v.inheritProviders(d, base); err != nil {
			return err
		}
		for _, name := range base.Names() {
			if _, overridden := d.Methods[name]; overridden {
				continue
			}
			if prev, exists := v.methods[name]; exists && prev.desc.Rule != base.methods[name].desc.Rule {
				return fmt.Errorf("ambiguous inherited method %q: %w", name, schema.ErrConflict)
			}
			v.methods[name] = base.methods[name]
		}
		v.modules = append(v.modules, base.modules...)
	}
	return nil
}
