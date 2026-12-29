// Package mib exposes the generated, module-qualified SMI definitions.
// It does not load MIB files or consult external SNMP configuration.
package mib

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"maps"
	"slices"
	"strings"
	"sync"
)

// Provenance records the selected module and its import closure.
type Provenance struct {
	Source       string   `json:"source,omitempty"`
	SHA256       string   `json:"sha256,omitempty"`
	Revision     string   `json:"revision,omitempty"`
	Dependencies []string `json:"dependencies,omitempty"`
	ImportDigest string   `json:"importDigest,omitempty"`
}

// Object describes a definition. OID is the canonical definition root,
// including no instance suffix even for scalars.
type Object struct {
	Provenance
	Table       string           `json:"table,omitempty"`
	Augments    string           `json:"augments,omitempty"`
	Units       string           `json:"units,omitempty"`
	DisplayHint string           `json:"displayHint,omitempty"`
	Module      string           `json:"module"`
	Name        string           `json:"name"`
	OID         string           `json:"oid"`
	Kind        string           `json:"kind"`
	Type        string           `json:"type,omitempty"`
	Syntax      string           `json:"syntax,omitempty"`
	Access      string           `json:"access,omitempty"`
	Entry       string           `json:"entry,omitempty"`
	Column      bool             `json:"column,omitempty"`
	Indexes     []Index          `json:"indexes,omitempty"`
	Ranges      [][2]int64       `json:"ranges,omitempty"`
	Enums       map[string]int64 `json:"enums,omitempty"`
}

// Index is one ordered part of an SMI INDEX clause following AUGMENTS.
type Index struct {
	Module  string      `json:"module"`
	Name    string      `json:"name"`
	Type    string      `json:"type"`
	Syntax  string      `json:"syntax,omitempty"`
	Ranges  [][2]uint32 `json:"ranges,omitempty"`
	Implied bool        `json:"implied,omitempty"`
}

// Segment locates one independent compressed module and its OID prefixes.
type Segment struct {
	Provenance
	Offset   int      `json:"offset"`
	Length   int      `json:"length"`
	Prefixes []string `json:"prefixes"`
}

// Manifest binds a generated catalog to its exact source selection.
type Manifest struct {
	Source  string             `json:"source"`
	Modules map[string]Segment `json:"modules"`
}

//go:embed catalog.bin
var archive []byte

//go:embed manifest.json
var metadata []byte

var digest = sync.OnceValue(func() string {
	h := sha256.New()
	h.Write(metadata)
	h.Write(archive)
	return hex.EncodeToString(h.Sum(nil))
})

// Version returns a stable fingerprint of the inputs and compiled definitions.
func Version() string { return digest() }

type directory struct {
	entries map[string]func() *definitions
	prefix  map[string][]string
}

type definitions struct {
	objects []Object
	byOID   []int
}

var load = sync.OnceValue(func() *directory {
	var m Manifest
	if err := json.Unmarshal(metadata, &m); err != nil {
		panic(err)
	}
	d := &directory{entries: make(map[string]func() *definitions), prefix: make(map[string][]string)}
	for _, name := range slices.Sorted(maps.Keys(m.Modules)) {
		segment := m.Modules[name]
		for _, prefix := range segment.Prefixes {
			d.prefix[prefix] = append(d.prefix[prefix], name)
		}
		d.entries[name] = sync.OnceValue(func() *definitions {
			z, err := gzip.NewReader(bytes.NewReader(archive[segment.Offset : segment.Offset+segment.Length]))
			if err != nil {
				panic(err)
			}
			defer z.Close()
			var objects []Object
			if err = json.NewDecoder(z).Decode(&objects); err != nil {
				panic(err)
			}
			index := make([]int, len(objects))
			for i := range index {
				objects[i].Provenance = segment.Provenance
				index[i] = i
			}
			slices.SortStableFunc(index, func(i, j int) int { return strings.Compare(objects[i].OID, objects[j].OID) })
			return &definitions{objects, index}
		})
	}
	return d
})

// Modules returns all included modules in lexical order.
func Modules() []string { return slices.Sorted(maps.Keys(load().entries)) }

// Clone copies all mutable metadata, including every INDEX size constraint.
func Clone(o Object) Object {
	o.Dependencies = slices.Clone(o.Dependencies)
	o.Enums = maps.Clone(o.Enums)
	o.Ranges = slices.Clone(o.Ranges)
	o.Indexes = slices.Clone(o.Indexes)
	for i := range o.Indexes {
		o.Indexes[i].Ranges = slices.Clone(o.Indexes[i].Ranges)
	}
	return o
}

// Objects returns independent definitions in lexical name order.
func Objects(module string) []Object {
	read, ok := load().entries[module]
	if !ok {
		return nil
	}
	src := read().objects
	out := make([]Object, len(src))
	for i, o := range src {
		out[i] = Clone(o)
	}
	return out
}

// Lookup resolves a name within one declared module.
func Lookup(module, name string) (Object, bool) {
	read, ok := load().entries[module]
	if ok {
		data := read().objects
		i, found := slices.BinarySearchFunc(data, name, func(o Object, n string) int { return strings.Compare(o.Name, n) })
		if found {
			return Clone(data[i]), true
		}
	}
	return Object{}, false
}

// Prefix returns the first nine arcs, or a complete shorter OID.
func Prefix(oid string) string {
	pos := 0
	for range 9 {
		n := strings.IndexByte(oid[pos:], '.')
		if n < 0 {
			return oid
		}
		pos += n + 1
	}
	return oid[:pos-1]
}

// LookupOID returns every exact definition at oid. Module aliases are retained.
func LookupOID(oid string) []Object {
	oid = strings.TrimPrefix(oid, ".")
	d := load()
	var result []Object
	for _, name := range d.prefix[Prefix(oid)] {
		set := d.entries[name]()
		i, _ := slices.BinarySearchFunc(set.byOID, oid, func(index int, s string) int { return strings.Compare(set.objects[index].OID, s) })
		for ; i < len(set.byOID); i++ {
			o := set.objects[set.byOID[i]]
			if o.OID != oid {
				break
			}
			result = append(result, Clone(o))
		}
	}
	return result
}

// Product resolves only unique enterprise registrations.
func Product(oid string) (string, bool) {
	var label string
	for _, o := range LookupOID(oid) {
		if o.Kind != "registration" || !strings.HasPrefix(o.OID, "1.3.6.1.4.1.") {
			continue
		}
		if label != "" && label != o.Name {
			return "", false
		}
		label = o.Name
	}
	return label, label != ""
}

// Names lists local leaf and registration names. Passing a qualified
// table or entry restricts the result to its member columns.
func Names(module, parent string) []string {
	read, ok := load().entries[module]
	if !ok {
		return nil
	}
	var names []string
	for _, object := range read().objects {
		if parent == "" || object.Table == parent || object.Entry == parent {
			names = append(names, object.Name)
		}
	}
	return names
}
