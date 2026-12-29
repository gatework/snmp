//go:build ignore

// Compare vendored files to the Go module cache without importing upstream tooling.
package main

import (
	"bytes"
	"fmt"
	"io/fs"
	"log"
	"os"
	"path/filepath"
)

func main() {
	if len(os.Args) != 2 {
		log.Fatal("expected clean vendor directory")
	}
	if err := compare(os.Args[1], "vendor", true); err != nil {
		log.Fatal(err)
	}
	if err := compare("vendor", os.Args[1], false); err != nil {
		log.Fatal(err)
	}
}

func compare(root, other string, required bool) error {
	return filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || d.Name() == ".DS_Store" {
			return nil
		}
		if !d.Type().IsRegular() {
			return fmt.Errorf("unexpected file %s", path)
		}
		if required && filepath.Ext(path) != ".go" {
			switch d.Name() {
			case "LICENSE", "AUTHORS.md", "README.md", "modules.txt":
			default:
				return nil
			}
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		right, err := os.ReadFile(filepath.Join(other, rel))
		if err != nil {
			return err
		}
		left, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if !bytes.Equal(left, right) {
			return fmt.Errorf("vendor mismatch %s", rel)
		}
		return nil
	})
}
