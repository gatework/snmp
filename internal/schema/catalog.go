// Package schema combines compiled MIBs and per-client read-only extensions.
package schema

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"

	"github.com/gatework/snmp/internal/indexcodec"
	"github.com/gatework/snmp/internal/mib"
	"github.com/gatework/snmp/internal/model"
)

// ErrConflict indicates incompatible definitions at the same name or OID.
var ErrConflict = errors.New("snmp: conflicting MIB definitions")

// Catalog is immutable. Its zero value selects the built-in MIBs.
type Catalog struct {
	byName   map[string]mib.Object
	byOID    map[string][]string
	byModule map[string][]string
	version  string
}

// Version identifies the exact catalog including extensions, regardless of insertion order.
func (c Catalog) Version() string {
	if c.version == "" {
		return mib.Version()
	}
	return c.version
}

// Modules lists the selected names without loading their definitions.
func (c Catalog) Modules() []string {
	all := mib.Modules()
	all = slices.AppendSeq(all, maps.Keys(c.byModule))
	slices.Sort(all)
	return slices.Compact(all)
}

// Extension reports whether a qualified leaf was supplied by the caller.
func (c Catalog) Extension(name model.Symbol) bool {
	_, found := c.byName[string(name)]
	return found
}

// Lookup resolves a module-qualified name and returns an independent definition.
func (c Catalog) Lookup(name model.Symbol) (mib.Object, bool) {
	if o, ok := c.byName[string(name)]; ok {
		return mib.Clone(o), true
	}
	module, key, ok := strings.Cut(string(name), "::")
	if !ok {
		return mib.Object{}, false
	}
	return mib.Lookup(module, key)
}

// LookupOID returns all exact definitions of the root, including synonyms.
func (c Catalog) LookupOID(root model.OID) []mib.Object {
	key := strings.TrimPrefix(string(root), ".")
	out := mib.LookupOID(key)
	for _, n := range c.byOID[key] {
		out = append(out, mib.Clone(c.byName[n]))
	}
	return out
}

// Readable excludes registration nodes and unvalidated table layouts.
func Readable(o mib.Object) bool {
	return o.Type != "" && (o.Access == "ReadOnly" || o.Access == "ReadWrite" || o.Access == "Create") &&
		(o.Kind == "scalar" && !o.Column || o.Kind == "column" && o.Column && len(o.Indexes) > 0)
}

// Resolve returns a complete scalar instance or a table column root.
func (c Catalog) Resolve(name model.Symbol) (model.OID, error) {
	o, ok := c.Lookup(name)
	if !ok || !Readable(o) {
		return "", fmt.Errorf("%w: %s", model.ErrUnsupported, name)
	}
	if !o.Column {
		return model.OID(o.OID + ".0"), nil
	}
	return model.OID(o.OID), nil
}

// Check validates the query kind and prepares a per-row suffix validator.
// The layout is resolved once per walk, including augmented columns.
func (c Catalog) Check(s model.Symbol, column bool) (func(model.Index) error, error) {
	o, ok := c.Lookup(s)
	if !ok || !Readable(o) {
		return nil, model.ErrUnsupported
	}
	if o.Column != column {
		return nil, model.ErrMalformed
	}
	if !column {
		return func(model.Index) error { return model.ErrMalformed }, nil
	}
	layout := indexcodec.Layout(o)
	return func(idx model.Index) error { return indexcodec.ValidateParts(o.OID, idx, layout) }, nil
}

// Extend merges a generated extension into a separate immutable copy.
// It never expands the write policy or changes device identification.
func (c Catalog) Extend(objects []mib.Object) (Catalog, error) {
	return c.merge(objects, true)
}

// WithModules merges independently linked modules. A shared OID is not
// an identity. Qualified names may never change an existing definition.
func (c Catalog) WithModules(objects []mib.Object) (Catalog, error) {
	return c.merge(objects, false)
}

// DecodeIndex decodes an instance suffix according to this column's resolved INDEX.
func (c Catalog) DecodeIndex(name model.Symbol, index model.Index) ([]indexcodec.Part, error) {
	o, ok := c.Lookup(name)
	if !ok || !o.Column {
		return nil, model.ErrUnsupported
	}
	return indexcodec.DecodeParts(o.OID, index, indexcodec.Layout(o))
}

// EncodeIndex returns the canonical suffix of a table row.
func (c Catalog) EncodeIndex(name model.Symbol, parts ...indexcodec.Part) (model.Index, error) {
	o, ok := c.Lookup(name)
	if !ok || !o.Column {
		return "", model.ErrUnsupported
	}
	return indexcodec.Encode(o.OID, indexcodec.Layout(o), parts)
}

// ValidPrefix accepts a proper prefix ending at an INDEX component boundary.
// Variable length identifiers must include their entire encoded value.
func (c Catalog) ValidPrefix(name model.Symbol, idx model.Index) bool {
	o, ok := c.Lookup(name)
	if !ok || !o.Column || len(o.Indexes) < 2 {
		return false
	}
	parts := indexcodec.Layout(o)
	for n := 1; n < len(parts); n++ {
		if err := indexcodec.ValidateParts(o.OID, idx, parts[:n]); err == nil {
			used := strings.Count(o.OID, ".") + strings.Count(string(idx), ".") + 2
			return fitsIndex(used, o.Indexes[n:])
		}
	}
	return false
}

// Symbols returns all qualified symbols in a module in lexical order.
func (c Catalog) Symbols(module string) []model.Symbol {
	out := make([]model.Symbol, 0, len(c.byModule[module]))
	for _, name := range mib.Names(module, "") {
		out = append(out, model.Symbol(module+"::"+name))
	}
	for _, name := range c.byModule[module] {
		out = append(out, model.Symbol(name))
	}
	if len(c.byModule[module]) > 0 {
		slices.Sort(out)
	}
	return out
}

// Columns lists the readable columns of a qualified table or entry.
// An augmented entry remains distinct from its base table.
func (c Catalog) Columns(name model.Symbol) []model.Symbol {
	module, _, ok := strings.Cut(string(name), "::")
	if !ok {
		return nil
	}
	var out []model.Symbol
	for _, local := range mib.Names(module, string(name)) {
		if o, found := mib.Lookup(module, local); found && Readable(o) {
			out = append(out, model.Symbol(module+"::"+local))
		}
	}
	for _, key := range c.byModule[module] {
		o := c.byName[key]
		if o.Column && Readable(o) && (o.Table == string(name) || o.Entry == string(name)) {
			out = append(out, model.Symbol(key))
		}
	}
	slices.Sort(out)
	return out
}

func (c Catalog) merge(objects []mib.Object, strict bool) (Catalog, error) {
	next := Catalog{byName: make(map[string]mib.Object)}
	added := make(map[string]bool)
	maps.Copy(next.byName, c.byName)

	for _, o := range objects {
		name := o.Module + "::" + o.Name
		if err := validate(o); err != nil {
			return Catalog{}, fmt.Errorf("%s: %w", name, err)
		}
		o = canonicalObject(o)
		if prev, ok := next.Lookup(model.Symbol(name)); ok {
			if !strict && o.SHA256 != "" && o.SHA256 == prev.SHA256 {
				// The same checked-in source can live under a different
				// local path. Retain the canonical embedded provenance.
				prev.Provenance = o.Provenance
			}
			if reflect.DeepEqual(o, prev) {
				continue
			}
			return Catalog{}, fmt.Errorf("%s: %w", name, ErrConflict)
		}
		if strict && (added[o.OID] || len(c.LookupOID(model.OID(o.OID))) > 0) {
			return Catalog{}, fmt.Errorf("%s: %w", o.OID, ErrConflict)
		}
		next.byName[name] = o
		if strict {
			added[o.OID] = true
		}
	}
	if len(next.byName) == len(c.byName) {
		return c, nil
	}
	next.byOID = make(map[string][]string)
	next.byModule = make(map[string][]string)
	for _, name := range slices.Sorted(maps.Keys(next.byName)) {
		o := next.byName[name]
		next.byModule[o.Module] = append(next.byModule[o.Module], name)
		next.byOID[o.OID] = append(next.byOID[o.OID], name)
	}
	b, err := json.Marshal(next.byName)
	if err != nil {
		return Catalog{}, fmt.Errorf("snmp: encode catalog: %w", err)
	}
	hash := sha256.Sum256(append([]byte(mib.Version()), b...))
	next.version = hex.EncodeToString(hash[:])
	return next, nil
}
