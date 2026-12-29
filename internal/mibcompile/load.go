package mibcompile

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"slices"
	"strings"

	"github.com/golangsnmp/gomib"

	"github.com/gatework/snmp/internal/mib"
)

// Load selects modules by their declarations, regardless of file extension.
// sources optionally disambiguates module names with filesystem-relative paths.
// Dependencies participate in linking and provenance but only requested
// modules expose new symbols to the caller.
func Load(ctx context.Context, fsys fs.FS, modules []string, sources map[string]string) ([]mib.Object, []Diagnostic, error) {
	if fsys == nil || len(modules) == 0 {
		return nil, nil, errors.New("MIB filesystem and module names required")
	}
	s, err := scan(ctx, fsys, sources)
	if err != nil {
		return nil, nil, err
	}
	names := slices.Clone(modules)
	slices.Sort(names)
	names = slices.Compact(names)
	data, r, err := Compile(ctx, s, names)
	issues := r.diagnostics()
	if err != nil {
		return nil, issues, err
	}
	var objects []mib.Object
	for _, name := range names {
		if _, ok := data[name]; !ok {
			return nil, issues, fmt.Errorf("missing MIB module %q: %w", name, fs.ErrNotExist)
		}
		start := len(objects)
		for _, o := range data[name] {
			switch o.Access {
			case "ReadOnly", "ReadWrite", "Create":
				objects = append(objects, o)
			default:
				if o.Kind == "registration" {
					objects = append(objects, o)
				}
			}
		}
		if len(objects) == start {
			return nil, issues, fmt.Errorf("no verified definitions in %s", name)
		}
	}
	return objects, issues, nil
}

func (r *Report) diagnostics() []Diagnostic {
	keys := slices.Collect(maps.Keys(r.Counts))
	slices.SortFunc(keys, func(a, b [2]string) int { return slices.Compare(a[:], b[:]) })
	out := r.Issues
	for _, key := range keys {
		out = append(out, Diagnostic{Module: key[0], Message: fmt.Sprintf("%s (%d)", key[1], r.Counts[key])})
	}
	return out
}

type fileIndex struct {
	fsys    fs.FS
	paths   map[string][]string
	digests map[string][sha256.Size]byte
}

func scan(ctx context.Context, fsys fs.FS, sources map[string]string) (*fileIndex, error) {
	s := &fileIndex{fsys: fsys, paths: make(map[string][]string), digests: make(map[string][sha256.Size]byte)}
	err := fs.WalkDir(fsys, ".", func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return fmt.Errorf("scan MIBs: %w", err)
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if entry.IsDir() {
			if path != "." && (entry.Name() == "EXTRAS" || strings.HasPrefix(entry.Name(), ".")) {
				return fs.SkipDir
			}
			return nil
		}
		if !entry.Type().IsRegular() || strings.HasPrefix(entry.Name(), ".") {
			return nil
		}
		b, err := fs.ReadFile(fsys, path)
		if err != nil {
			return fmt.Errorf("scan %s: %w", path, err)
		}
		if bytes.HasPrefix(b, []byte("version https://git-lfs.github.com/spec/")) {
			return fmt.Errorf("missing LFS content: %s", path)
		}
		for _, name := range gomib.ScanModuleNames(b) {
			if !slices.Contains(s.paths[name], path) {
				s.paths[name] = append(s.paths[name], path)
			}
		}
		s.digests[path] = sha256.Sum256(b)
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("MIB source directory: %w", err)
	}
	for _, name := range slices.Sorted(maps.Keys(sources)) {
		path := sources[name]
		if !fs.ValidPath(path) || !slices.Contains(s.paths[name], path) {
			return nil, fmt.Errorf("MIB %s not declared at %q", name, path)
		}
		s.paths[name] = []string{path}
	}
	return s, nil
}

func (s *fileIndex) Find(name string) (gomib.FindResult, error) {
	paths := s.paths[name]
	if len(paths) == 0 {
		return gomib.FindResult{}, fs.ErrNotExist
	}
	if len(paths) != 1 {
		return gomib.FindResult{}, fmt.Errorf("ambiguous module %s, select a source from %v", name, paths)
	}
	path := paths[0]
	b, err := fs.ReadFile(s.fsys, path)
	if err != nil {
		return gomib.FindResult{}, fmt.Errorf("read %s: %w", path, err)
	}
	if sha256.Sum256(b) != s.digests[path] {
		return gomib.FindResult{}, fmt.Errorf("MIB changed while loading: %s", path)
	}
	return gomib.FindResult{Path: path, Content: b}, nil
}

func (s *fileIndex) ListModules() ([]string, error) { return slices.Sorted(maps.Keys(s.paths)), nil }
