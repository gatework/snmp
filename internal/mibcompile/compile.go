// Package mibcompile links SMI modules into immutable MIB definitions.
package mibcompile

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"slices"

	"github.com/golangsnmp/gomib"
	smi "github.com/golangsnmp/gomib/mib"

	"github.com/gatework/snmp/internal/mib"
)

// Diagnostic identifies an unresolved reference or rejected declaration.
type Diagnostic struct {
	Module  string `json:"module"`
	Symbol  string `json:"symbol"`
	Message string `json:"message"`
}

// Report separates declaration failures from parser error counts by module and code.
type Report struct {
	Issues []Diagnostic
	Counts map[[2]string]int
}

func (r *Report) warn(module, symbol, reason string) {
	r.Issues = append(r.Issues, Diagnostic{module, symbol, reason})
}

// Capture the exact bytes used by the resolver. A second read could see a
// different INDEX declaration from the one that produced the resolved tree.
type snapshot struct {
	gomib.Source
	files  map[string]gomib.FindResult
	hashes map[string]string
}

func (s *snapshot) Find(name string) (gomib.FindResult, error) {
	if f, ok := s.files[name]; ok {
		return f, nil
	}
	f, err := s.Source.Find(name)
	if err != nil {
		return f, fmt.Errorf("MIB %s: %w", name, err)
	}
	hash := sha256.Sum256(f.Content)
	s.hashes[name] = hex.EncodeToString(hash[:])
	s.files[name] = f
	return f, nil
}

// Compile isolates the resolver by IMPORTS closure. gomib attaches rows to
// numeric tree nodes, so resolving unrelated roots in one tree can silently
// replace a column's parent when modules reuse the same OID.
func Compile(ctx context.Context, src gomib.Source, modules []string) (map[string][]mib.Object, Report, error) {
	r := Report{Counts: make(map[[2]string]int)}
	if len(modules) == 0 {
		return nil, r, errors.New("empty module selection")
	}
	s := &snapshot{Source: src, files: make(map[string]gomib.FindResult), hashes: make(map[string]string)}
	data := make(map[string][]mib.Object)
	all := make(map[string]declarations)
	queued := make(map[string]bool)
	var pending []string
	enqueue := func(name string) {
		if !queued[name] {
			queued[name] = true
			pending = append(pending, name)
		}
	}
	for _, name := range modules {
		enqueue(name)
	}
	slices.Sort(pending)
	for len(pending) > 0 {
		name := pending[0]
		pending = pending[1:]
		m, err := gomib.Load(ctx, gomib.WithSource(s), gomib.WithModules(name))
		if err != nil && (m == nil || !errors.Is(err, gomib.ErrDiagnosticThreshold) && !errors.Is(err, gomib.ErrMissingModules)) {
			return nil, r, fmt.Errorf("link %s: %w", name, err)
		}
		mod := m.Module(name)
		if mod == nil {
			r.warn(name, "", "module missing or ambiguous")
			continue
		}
		for _, dep := range m.Modules() {
			enqueue(dep.Name())
			if _, ok := all[dep.Name()]; !ok {
				info, err := readDeclarations(s.files[dep.Name()].Content, dep)
				if err != nil {
					return nil, r, err
				}
				all[dep.Name()] = info
			}
		}
		r.collect(m, name)
		objects := extract(mod, &r, all)
		origin := s.origin(m, mod)
		for i := range objects {
			objects[i].Provenance = origin
		}
		data[name] = objects
	}
	slices.SortFunc(r.Issues, func(a, b Diagnostic) int {
		return slices.Compare([]string{a.Module, a.Symbol, a.Message}, []string{b.Module, b.Symbol, b.Message})
	})
	return data, r, nil
}

func (r *Report) collect(m *smi.Mib, name string) {
	for _, diag := range m.Diagnostics() {
		if diag.Module == name && diag.Severity <= smi.SeverityError {
			r.Counts[[2]string{name, diag.Code}]++
		}
	}
	for _, u := range m.Unresolved() {
		if u.Module == name {
			r.warn(u.Module, u.Symbol, u.Reason)
		}
	}
}

func (s *snapshot) origin(m *smi.Mib, mod *smi.Module) mib.Provenance {
	p := mib.Provenance{Source: mod.SourcePath(), SHA256: s.hashes[mod.Name()], Revision: mod.LastUpdated()}
	deps := make(map[string]string)
	for _, dep := range m.Modules() {
		if dep != mod && !dep.IsBase() {
			deps[dep.Name()] = s.hashes[dep.Name()]
		}
	}
	for _, imp := range mod.Imports() {
		if _, ok := deps[imp.Module]; !ok {
			deps[imp.Module] = s.hashes[imp.Module]
		}
	}
	if len(deps) > 0 {
		p.Dependencies = slices.Sorted(maps.Keys(deps))
		h := sha256.New()
		for _, dep := range p.Dependencies {
			fmt.Fprintf(h, "%s\x00%s\x00%s\x00", dep, s.files[dep].Path, deps[dep])
		}
		p.ImportDigest = hex.EncodeToString(h.Sum(nil))
	}
	return p
}
