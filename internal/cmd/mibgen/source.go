package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"github.com/golangsnmp/gomib"
)

type source struct {
	files map[string][]string
	path  map[string]string
	mu    sync.Mutex
	used  map[string]string
}

func digest(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func (s *source) Find(name string) (gomib.FindResult, error) {
	paths := s.files[name]
	if len(paths) != 1 {
		return gomib.FindResult{}, fs.ErrNotExist
	}
	b, err := os.ReadFile(s.path[paths[0]])
	if err == nil {
		s.mu.Lock()
		s.used[paths[0]] = digest(b)
		s.mu.Unlock()
	}
	return gomib.FindResult{Content: b, Path: paths[0]}, err
}

func (s *source) ListModules() ([]string, error) { return slices.Sorted(maps.Keys(s.files)), nil }

func (s *source) add(path, logical string) error {
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer root.Close()
	b, err := root.ReadFile(filepath.Base(path))
	if err != nil {
		return err
	}
	if bytes.HasPrefix(b, []byte("version https://git-lfs.github.com/spec/")) {
		return fmt.Errorf("missing LFS content: %s", logical)
	}
	for _, n := range gomib.ScanModuleNames(b) {
		if !slices.Contains(s.files[n], logical) {
			s.files[n] = append(s.files[n], logical)
		}
	}
	s.path[logical] = path
	return nil
}
func (s *source) scan(root, prefix string) error {
	return filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if path == root {
			return nil
		}
		if entry.IsDir() {
			if entry.Name() == "EXTRAS" || strings.HasPrefix(entry.Name(), ".") {
				return fs.SkipDir
			}
			return nil
		}
		if !entry.Type().IsRegular() || strings.HasPrefix(entry.Name(), ".") {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		return s.add(path, prefix+filepath.ToSlash(rel))
	})
}

func newSource() *source {
	return &source{files: make(map[string][]string), path: make(map[string]string), used: make(map[string]string)}
}

func (s *source) supplement(dirs []string) ([]string, error) {
	data, err := os.ReadFile("supplements.csv")
	if err != nil {
		return nil, err
	}
	records, err := csv.NewReader(bytes.NewReader(data)).ReadAll()
	if err != nil {
		return nil, err
	}
	if len(records) < 2 {
		return nil, fmt.Errorf("empty supplements.csv")
	}
	var names []string
	for _, row := range records[1:] {
		if len(row) != 4 || !filepath.IsLocal(row[1]) || !strings.HasPrefix(row[3], "https://") {
			return nil, fmt.Errorf("invalid supplement entry %q", row)
		}
		full, err := supplementPath(dirs, row[1])
		if err != nil {
			return nil, err
		}
		if err := s.add(full, "extra/"+row[1]); err != nil {
			return nil, err
		}
		res, err := s.Find(row[0])
		if err != nil || digest(res.Content) != row[2] {
			return nil, fmt.Errorf("supplement mismatch %s", row[1])
		}
		names = append(names, row[0])
	}
	return names, nil
}

func (s *source) lock() []byte {
	var b strings.Builder
	fmt.Fprintln(&b, "netdisco-mibs 4.065 1dff2274ce5b6bf89524642cb367961550a272ed")
	fmt.Fprintln(&b, "github.com/golangsnmp/gomib v0.13.2")
	for _, p := range slices.Sorted(maps.Keys(s.used)) {
		fmt.Fprintf(&b, "%s  %s\n", s.used[p], p)
	}
	return []byte(b.String())
}

func supplementPath(dirs []string, name string) (string, error) {
	var file string
	for _, dir := range dirs {
		path := filepath.Join(dir, filepath.FromSlash(name))
		root, err := os.OpenRoot(dir)
		if err != nil {
			return "", err
		}
		st, err := root.Lstat(filepath.FromSlash(name))
		if closeErr := root.Close(); closeErr != nil {
			return "", closeErr
		}
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return "", err
		}
		if !st.Mode().IsRegular() || file != "" {
			return "", fmt.Errorf("invalid or duplicate supplement %s", name)
		}
		file = path
	}
	if file == "" {
		return "", fmt.Errorf("missing supplement %s", name)
	}
	return file, nil
}
