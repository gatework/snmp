// Command mibgen compiles a locked set of local SMI definitions.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/gatework/snmp/internal/mib"
)

func main() {
	if err := run(context.Background()); err != nil {
		fmt.Fprintln(os.Stderr, "mibgen:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context) error {
	root := flag.String("mibs", "", "path to the MIB tree")
	var extra []string
	flag.Func("extra", "supplemental MIB directory (repeatable)", func(path string) error { extra = append(extra, path); return nil })
	check := flag.Bool("check", false, "verify output without writing")
	lock := flag.Bool("refresh-lock", false, "update the reviewed input hashes")
	extension := flag.Bool("extension", false, "write selected modules to stdout as a JSON array")
	selected := flag.String("modules", "", "comma-separated module names for extension")
	flag.Parse()
	if *root == "" || flag.NArg() != 0 {
		return errors.New("use --mibs <directory>")
	}
	s := newSource()
	if err := s.scan(*root, "base/"); err != nil {
		return err
	}
	names := strings.FieldsFunc(*selected, func(r rune) bool { return r == ',' || r == ' ' })
	if *extension {
		if *check || *lock || len(names) == 0 {
			return errors.New("--extension requires --modules and does not write project files")
		}
		for i, dir := range extra {
			if err := s.scan(dir, fmt.Sprintf("extra%d/", i)); err != nil {
				return err
			}
		}
	} else {
		if len(extra) == 0 || len(names) > 0 || *check && *lock {
			return errors.New("use --extra <directory> with the pinned module selection")
		}
		var err error
		names, err = s.pinned(*root, extra)
		if err != nil {
			return err
		}
	}
	slices.Sort(names)
	names = slices.Compact(names)
	d := new(diagnostics)
	data, err := compile(ctx, s, names, d)
	if err != nil {
		return err
	}
	if *extension {
		return export(os.Stdout, names, data, d)
	}
	return save(data, s, d, *check, *lock)
}

func (s *source) pinned(root string, extra []string) ([]string, error) {
	version, err := os.ReadFile(filepath.Join(root, "VERSION"))
	if err != nil || strings.TrimSpace(string(version)) != "4.065" {
		return nil, errors.New("expected netdisco-mibs 4.065")
	}
	b, err := os.ReadFile("modules.txt")
	if err != nil {
		return nil, err
	}
	added, err := s.supplement(extra)
	if err != nil {
		return nil, err
	}
	return append(strings.Fields(string(b)), added...), nil
}

func export(w io.Writer, names []string, data map[string][]mib.Object, d *diagnostics) error {
	var result []mib.Object
	registrations := make(map[string]string)
	for _, name := range names {
		if len(data[name]) == 0 {
			return fmt.Errorf("missing, ambiguous or empty module %q", name)
		}
		if err := d.extensionError(name); err != nil {
			return err
		}
		start := len(result)
		for _, o := range data[name] {
			switch o.Kind {
			case "registration":
				// Enterprise roots are often repeated by every vendor module.
				if registrations[o.OID] == o.Name || existingRegistration(o) {
					continue
				}
				registrations[o.OID] = o.Name
			default:
				if o.Access != "ReadOnly" && o.Access != "ReadWrite" && o.Access != "Create" {
					continue
				}
			}
			result = append(result, o)
		}
		if len(result) == start {
			return fmt.Errorf("module %s has no eligible extension objects", name)
		}
	}
	return json.NewEncoder(w).Encode(result)
}

func (d *diagnostics) extensionError(name string) error {
	for _, issue := range d.issues {
		if issue[0] == name && !strings.HasPrefix(issue[2], "registration alias of ") {
			return fmt.Errorf("%s::%s: %s", name, issue[1], issue[2])
		}
	}
	for _, code := range []string{"parse-error", "oid-recursive", "oid-orphan", "unexpected-character", "type-unknown", "index-unresolved", "enum-name-redefinition", "oid-registered"} {
		if d.counts[[2]string{name, code}] > 0 {
			return fmt.Errorf("%s has %s", name, code)
		}
	}
	return nil
}

func existingRegistration(o mib.Object) bool {
	return slices.ContainsFunc(mib.LookupOID(o.OID), func(old mib.Object) bool {
		return old.Kind == "registration" && old.Name == o.Name && old.Module != o.Module
	})
}
