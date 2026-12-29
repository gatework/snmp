package main

import (
	"bytes"
	"compress/gzip"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"slices"
	"strconv"
	"strings"

	"github.com/gatework/snmp/internal/mib"
)

func generate(data map[string][]mib.Object, source string) ([]byte, []byte, error) {
	var buf bytes.Buffer
	meta := mib.Manifest{Source: source, Modules: make(map[string]mib.Segment)}
	for _, name := range slices.Sorted(maps.Keys(data)) {
		start := buf.Len()
		prefixes := map[string]bool{}
		objects := slices.Clone(data[name])
		var origin mib.Provenance
		if len(objects) > 0 {
			origin = objects[0].Provenance
		}
		for i, o := range objects {
			objects[i].Provenance = mib.Provenance{}
			prefixes[mib.Prefix(o.OID)] = true
		}
		z := gzip.NewWriter(&buf)
		if err := json.NewEncoder(z).Encode(objects); err != nil {
			return nil, nil, err
		}
		if err := z.Close(); err != nil {
			return nil, nil, err
		}
		meta.Modules[name] = mib.Segment{Provenance: origin, Offset: start, Length: buf.Len() - start, Prefixes: slices.Sorted(maps.Keys(prefixes))}
	}
	m, err := json.Marshal(meta)
	return m, buf.Bytes(), err
}

func put(path string, data []byte, check bool) error {
	root, err := os.OpenRoot("../../..")
	if err != nil {
		return err
	}
	defer root.Close()
	if check {
		old, err := root.ReadFile(path)
		if err != nil {
			return err
		}
		if !bytes.Equal(old, data) {
			return fmt.Errorf("stale generated file %s", path)
		}
		return nil
	}
	return root.WriteFile(path, data, 0600)
}

func report(path string, header []string, rows [][]string, check bool) error {
	slices.SortFunc(rows, func(a, b []string) int { return slices.Compare(a, b) })
	var buf bytes.Buffer
	w := csv.NewWriter(&buf)
	if err := w.Write(header); err != nil {
		return err
	}
	if err := w.WriteAll(rows); err != nil {
		return err
	}
	return put("docs/mib-"+path+".csv", buf.Bytes(), check)
}

func save(data map[string][]mib.Object, s *source, d *diagnostics, check, lock bool) error {
	mods, err := os.ReadFile("modules.txt")
	if err != nil {
		return err
	}
	supp, err := os.ReadFile("supplements.csv")
	if err != nil {
		return err
	}
	source := s.lock()
	if err := put("internal/cmd/mibgen/sources.lock", source, check || !lock); err != nil {
		return err
	}
	fingerprint := digest(bytes.Join([][]byte{source, mods, supp}, []byte("\x00")))
	meta, bin, err := generate(data, fingerprint)
	if err != nil {
		return err
	}
	var count [][]string
	total := 0
	for name, objects := range data {
		kind := map[string]int{}
		for _, o := range objects {
			kind[o.Kind]++
		}
		total += len(objects)
		count = append(count, []string{name, strconv.Itoa(kind["scalar"]), strconv.Itoa(kind["column"]), strconv.Itoa(kind["registration"])})
	}
	var diags [][]string
	for k, n := range d.counts {
		diags = append(diags, []string{k[0], k[1], strconv.Itoa(n)})
	}
	fmt.Printf("%d modules, %d objects, %d issues, %d bytes\n", len(data), total, len(d.issues), len(bin))
	return errors.Join(
		put("internal/mib/catalog.bin", bin, check), put("internal/mib/manifest.json", meta, check),
		report("modules", strings.Fields("module scalars columns registrations"), count, check),
		report("issues", strings.Fields("module symbol issue"), d.issues, check),
		report("diagnostics", strings.Fields("module code count"), diags, check),
	)
}
