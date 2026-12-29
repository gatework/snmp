// Package catalog validates private device inputs against the compiled MIBs.
package catalog

import (
	_ "embed"
	"encoding/json"
	"maps"
	"slices"
	"strings"
	"sync"

	"github.com/gatework/snmp/internal/mib"
	"github.com/gatework/snmp/internal/model"
	"github.com/gatework/snmp/internal/schema"
)

// Binding describes one scalar instance or column root in the fixed MIB set.
type Binding struct {
	Key, OID, Access, Type, Symbol string
	Column                         bool

	Enums map[string]int64
}

// Readable permits only reviewed access kinds with a known syntax.
func (b Binding) Readable() bool {
	return b.Type != "" && (b.Access == "ReadOnly" || b.Access == "ReadWrite" || b.Access == "Create")
}

// Source identifies a scalar instance or a column and the exact drivers using it.
type Source struct {
	Key, Symbol, OID string
	Column           bool
	Drivers          []string
}

// Resolve validates a selected source, including fixed-instance suffixes.
func (s Source) Resolve(dir schema.Catalog) Binding {
	return resolve(Binding{Key: s.Key, Symbol: s.Symbol, OID: s.OID, Column: s.Column}, dir)
}

var inputs = sync.OnceValue(func() map[string]map[string]Source {
	out := make(map[string]map[string]Source)
	for _, s := range sources {
		for _, id := range s.Drivers {
			if out[id] == nil {
				out[id] = make(map[string]Source)
			}
			if _, dup := out[id][s.Key]; dup {
				panic("duplicate source for " + id + "/" + s.Key)
			}
			out[id][s.Key] = s
		}
	}
	return out
})

// Drivers lists devices with an explicit source selection.
func Drivers() []string { return slices.Sorted(maps.Keys(inputs())) }

// Inputs returns the inputs for one driver in stable order.
func Inputs(id string) []string { return slices.Sorted(maps.Keys(inputs()[id])) }

// Lookup returns a source verified by the built-in read directory.
func Lookup(id, key string) (Binding, bool) {
	return LookupIn(id, key, schema.Catalog{})
}

// LookupIn resolves only the driver’s selected sources in its read directory.
func LookupIn(id, key string, dir schema.Catalog) (Binding, bool) {
	src, ok := inputs()[id][key]
	if !ok {
		return Binding{}, false
	}
	return src.Resolve(dir), true
}

// resolve verifies the syntax, access and instance against the supplied directory.
func resolve(b Binding, dir schema.Catalog) Binding {
	o, ok := definition(b, dir)
	if !ok || !schema.Readable(o) {
		b.Type, b.Access = "", ""
		return b
	}
	b.Symbol = o.Module + "::" + o.Name
	b.Type, b.Access, b.Enums = o.Type, o.Access, o.Enums
	return b
}

func definition(b Binding, dir schema.Catalog) (mib.Object, bool) {
	if strings.Contains(b.Symbol, "::") {
		o, ok := dir.Lookup(model.Symbol(b.Symbol))
		return o, ok && matches(b, o, dir)
	}
	o, err := schema.NumericDefinition(dir, model.OID(b.OID))
	return o, err == nil && matches(b, o, dir)
}

func matches(b Binding, o mib.Object, dir schema.Catalog) bool {
	if b.Column {
		return o.OID == b.OID && o.Column
	}
	if o.Kind == "scalar" {
		return b.OID == o.OID+".0"
	}
	suffix, ok := strings.CutPrefix(b.OID, o.OID+".")
	if !ok || !o.Column {
		return false
	}
	_, err := dir.DecodeIndex(model.Symbol(o.Module+"::"+o.Name), model.Index(suffix))
	return err == nil
}

// Only product registrations reviewed in the release are model labels.
// A generic SMI registration may also be an enterprise or a table parent.
//
//go:embed products.json
var registrations []byte

var products = sync.OnceValue(func() map[string]string {
	var m map[string]string
	if err := json.Unmarshal(registrations, &m); err != nil {
		panic(err)
	}
	return m
})

// Product resolves an unambiguous registration from the pinned product MIBs.
func Product(oid string) (string, bool) {
	oid = strings.TrimPrefix(oid, ".")
	if oid == "0.0" {
		return "zeroDotZero", true
	}
	want, ok := products()[oid]
	if !ok {
		return "", false
	}
	label, unique := mib.Product(oid)
	if !unique || label != want {
		return "", false
	}
	return label, true
}
