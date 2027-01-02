package driver

import (
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"errors"
	"maps"
	"slices"
	"sync"

	"github.com/gatework/snmp/internal/model"
	"github.com/gatework/snmp/internal/ports"
	"github.com/gatework/snmp/internal/profile"
	"github.com/gatework/snmp/internal/query"
	"github.com/gatework/snmp/internal/schema"
)

//go:embed methods.json
var definitions []byte

var versionOfRules = sync.OnceValue(func() string {
	digest := sha256.Sum256(definitions)
	return hex.EncodeToString(digest[:])
})

// NativeRulesVersion fingerprints this build's embedded method rules.
func NativeRulesVersion() string { return versionOfRules() }

// Algorithms returns independent schemas for the native read operations
// available to the rule compiler. No transport or change methods are exposed.
func Algorithms() map[string]profile.Schema {
	out := projectionSchemas()
	portText := profile.Schema{Column: true, Index: "ifIndex", Kind: Octets}
	for _, name := range []string{"ports.duplex", "ports.mau_duplex", "ports.name", "ports.alias"} {
		out[name] = portText
	}
	for _, name := range []string{"inventory.model", "inventory.version", "system.name", "system.description"} {
		out[name] = profile.Schema{Kind: Octets}
	}
	out["system.object_id"] = profile.Schema{Kind: ObjectID}
	return out
}

// CompileReadRules reserves projections of composite domain objects. A
// different algorithm may be chosen via a domain provider or published under
// a new business name. This keeps the underlying typed object authoritative.
func CompileReadRules(data []byte, dir schema.Catalog) (*profile.Rules, error) {
	reserved := append(slices.Sorted(maps.Keys(projectionSchemas())), "ports.mau_duplex")
	return profile.Compile(data, dir, Algorithms(), reserved...)
}

// Only immutable definitions are shared. Device evidence and selected
// implementations are never cached by method name across devices.
var nativeRules = sync.OnceValues(func() (*profile.Rules, error) {
	return profile.Compile(definitions, schema.Catalog{}, Algorithms())
})

func (c *Client) builtinMethods() (profile.View, error) {
	if c.boundMethods != nil {
		return c.boundMethods()
	}
	return c.bindNative()
}

func (c *Client) bindNative() (profile.View, error) {
	r, err := nativeRules()
	if err != nil {
		return profile.View{}, err
	}
	return r.Bind(c.ReadProfile.Provider("ports", c.Profile().Driver), Identity{}, "")
}

// MethodNames returns all business names resolvable by this device.
func (c *Client) MethodNames() []string {
	names := Algorithms()
	for _, name := range c.ReadProfile.Names() {
		m, _ := c.ReadProfile.Lookup(name)
		if m.Describe().Disabled {
			delete(names, name)
		} else {
			names[name] = m.Describe().Schema
		}
	}
	return slices.Sorted(maps.Keys(names))
}

// Business resolves business metadata without a network operation.
func (c *Client) Business(name string) (profile.Descriptor, error) {
	if m, ok := c.ReadProfile.Lookup(name); ok {
		d := m.Describe()
		if d.Disabled {
			return d, ErrUnsupported
		}
		return d, nil
	}
	view, err := c.builtinMethods()
	if err != nil {
		return profile.Descriptor{}, err
	}
	if m, ok := view.Lookup(name); ok {
		return m.Describe(), nil
	}
	typ, ok := Algorithms()[name]
	if !ok {
		return profile.Descriptor{}, ErrUnsupported
	}
	return profile.Descriptor{Name: name, Rule: "native", Origin: "native", Schema: typ, Sources: []profile.Source{{Algorithm: name}}}, nil
}

// SourceSymbols describes the fixed candidate objects known before I/O.
// Composite projections with runtime-dependent tables record actual reads
// separately in MethodAttempt.
func SourceSymbols(src profile.Source) []Symbol {
	switch src.Algorithm {
	case "ports.mau_duplex":
		return []Symbol{mauActiveType, mauStatus}
	case "chassis.serial":
		return []Symbol{entPhysicalClass, entPhysicalSerialNum}
	case "access.authenticator_state":
		return []Symbol{dot1xAuthPaeState}
	}
	if src.Algorithm != "" {
		return nil
	}
	if src.IndexBy != "" {
		return []Symbol{src.Symbol, src.IndexBy}
	}
	return []Symbol{src.Symbol}
}

// ReadBusiness runs the selected implementation, sharing a single budget.
func (c *Client) ReadBusiness(ctx context.Context, name string, sel query.Selection) (Sample[[]profile.Row], error) {
	return c.MethodReader(nil).ReadBusiness(ctx, name, sel)
}

// ReadBusiness evaluates the same bound candidates as the typed device API.
func (r MethodReader) ReadBusiness(ctx context.Context, name string, sel query.Selection) (Sample[[]profile.Row], error) {
	c := r.client
	if err := c.CheckOpen(ctx); err != nil {
		return Sample[[]profile.Row]{}, err
	}
	ctx = c.Observation(ctx)
	if m, ok := c.ReadProfile.Lookup(name); ok {
		return m.ReadWithFallback(ctx, sel, r.source, r.nativeRead, r.fallback)
	}
	return r.nativeRead(ctx, name, sel)
}

func (r MethodReader) nativeRead(ctx context.Context, name string, sel query.Selection) (Sample[[]profile.Row], error) {
	v, err := r.client.builtinMethods()
	if err != nil {
		return Sample[[]profile.Row]{}, err
	}
	if m, ok := v.Lookup(name); ok {
		return m.ReadWithFallback(ctx, sel, r.source, r.nativeRead, r.fallback)
	}
	result, err := r.algorithm(ctx, name, sel)
	r.record(MethodAttempt{Algorithm: name, Exact: sel.Exact, Prefix: sel.Prefix, Completion: result.Completion, Rows: len(result.Data), Err: err})
	return result, err
}

func (r MethodReader) algorithm(ctx context.Context, name string, sel query.Selection) (Sample[[]profile.Row], error) {
	c := r.client
	// MAU already records both columns directly through r.source.
	if r.attempts != nil && name != "ports.mau_duplex" {
		ctx = query.WithObserver(ctx, r)
	}
	switch name {
	case "ports.mau_duplex":
		return r.mauDuplex(ctx, sel)
	case "inventory.version", "inventory.model":
		if err := checkAlgorithmSelection(name, sel); err != nil {
			return Sample[[]profile.Row]{}, err
		}
		asset, issue := c.readInventory(ctx)
		field := asset.Data.Model
		if name == "inventory.version" {
			field = asset.Data.Version
		}
		row := profile.Row{Value: methodText(field)}
		return Sample[[]profile.Row]{Data: []profile.Row{row}, Completion: asset.Completion, ObservedAt: asset.ObservedAt}, issue
	}
	return c.readProjection(ctx, name, sel)
}

func methodText(f Field[string]) Field[Value] {
	out := Field[Value]{State: f.State}
	if f.State == Present {
		out.Value = Value{Kind: Octets, Bytes: []byte(f.Value)}
	}
	return out
}

// A business candidate may need its driver's guard. A direct MIB read
// cannot silently authorize that guard, even under an alias for the root.
func (r MethodReader) leaf(ctx context.Context, s Symbol, sel query.Selection, direct bool) (Sample[map[Index]Field[Value]], error) {
	c := r.client
	var empty Sample[map[Index]Field[Value]]
	if err := query.CheckLeaf(c.Directory, s, sel); err != nil {
		return empty, err
	}
	ctx = c.Observation(ctx)
	root, _ := c.Directory.Resolve(s)
	if sel.Exact == "" && traversalPolicy(Profile{})(root) {
		if direct {
			return empty, model.ErrReadRestricted
		}
		active, err := nexusOverlay(ctx, c.reader)
		if err != nil {
			return empty, errors.Join(ErrIncomplete, err)
		}
		if !active {
			return Sample[map[Index]Field[Value]]{Completion: Complete, ObservedAt: c.ObservationTime(ctx)}, nil
		}
	}
	return query.ReadLeaf(ctx, c.reader, c.Directory, s, sel)
}

// readTextColumn checks that the business key remains a validated ifIndex,
// and refuses ambiguous joins instead of choosing a row by traversal order.
func (c *Client) readTextColumn(ctx context.Context, name string, sel query.Selection, base map[Index]Field[uint32], issues *[]error, sources map[Index][]ports.Source) map[Index]Field[string] {
	sample, err := c.ReadBusiness(ctx, name, sel)
	out := make(map[Index]Field[string], len(sample.Data))
	if err != nil && !model.Only(err, ErrUnsupported) {
		*issues = append(*issues, err)
	}
	for _, row := range sample.Data {
		if _, ok := base[row.Index]; !ok {
			*issues = append(*issues, ErrMalformed)
			continue
		}
		// A sparse source contributes no value to a merge. An exact
		// noSuchInstance must agree with a walk that omitted this key.
		// Only complete coverage below can establish overall absence.
		if row.Value.State == Absent {
			continue
		}
		val := Field[string]{State: row.Value.State}
		if row.Value.State == Present {
			text, e := query.RawText(row.Value.Value)
			if e != nil {
				val.State = Invalid
				*issues = append(*issues, e)
			} else {
				val.Value = text
			}
		}
		if prev, ok := out[row.Index]; ok && prev != val {
			val = Field[string]{State: Invalid}
			*issues = append(*issues, ErrMalformed)
		}
		out[row.Index] = val
		if sources != nil && val.State == Present {
			sources[row.Index] = append(sources[row.Index], ports.Source{Symbol: row.Symbol, SourceIndex: row.SourceIndex, Derived: row.Derived()})
		}
	}
	if sample.Completion == Complete {
		for k := range base {
			if _, ok := out[k]; !ok {
				out[k] = Field[string]{State: Absent}
			}
		}
	}
	return out
}
