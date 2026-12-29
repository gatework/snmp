package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/gatework/snmp/internal/mib"
	"github.com/gatework/snmp/internal/schema"
)

const testModule = `
EXAMPLE-TEST-MIB DEFINITIONS ::= BEGIN
IMPORTS
  OBJECT-TYPE, Integer32, enterprises FROM SNMPv2-SMI;
testRoot OBJECT IDENTIFIER ::= { enterprises 424242 }
testLabel OBJECT-TYPE
    SYNTAX OCTET STRING (SIZE (0..16))
    MAX-ACCESS read-write
    STATUS current
    DESCRIPTION "test label"
    ::= { testRoot 1 }
testTable OBJECT-TYPE
    SYNTAX SEQUENCE OF TestEntry
    MAX-ACCESS not-accessible
    STATUS current
    DESCRIPTION "test table"
    ::= { testRoot 2 }
testEntry OBJECT-TYPE
    SYNTAX TestEntry
    MAX-ACCESS not-accessible
    STATUS current
    DESCRIPTION "test row"
    INDEX { testIndex, IMPLIED testName }
    ::= { testTable 1 }
TestEntry ::= SEQUENCE {
    testIndex Integer32,
    testName OCTET STRING,
    testState INTEGER
}
testIndex OBJECT-TYPE
    SYNTAX Integer32 (1..17)
    MAX-ACCESS not-accessible
    STATUS current
    DESCRIPTION "index"
    ::= { testEntry 1 }
testName OBJECT-TYPE
    SYNTAX OCTET STRING (SIZE (1..16))
    MAX-ACCESS not-accessible
    STATUS current
    DESCRIPTION "name"
    ::= { testEntry 2 }
testState OBJECT-TYPE
    SYNTAX INTEGER { up(1), down(2) }
    MAX-ACCESS read-only
    STATUS current
    DESCRIPTION "state"
    ::= { testEntry 3 }
END
`

func writeFile(t *testing.T, dir, name, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
}

func compileSample(t *testing.T, body string) (map[string][]mib.Object, *source, *diagnostics) {
	t.Helper()
	dir := t.TempDir()
	writeFile(t, dir, "unrelated.txt", "Nothing here")
	writeFile(t, dir, "nonstandard.smi.ext", body)
	s := newSource()
	if err := s.scan(dir, "fixtures/"); err != nil {
		t.Fatal(err)
	}
	d := new(diagnostics)
	data, err := compile(t.Context(), s, []string{"EXAMPLE-TEST-MIB"}, d)
	if err != nil {
		t.Fatal(err)
	}
	return data, s, d
}

func TestSMIAndExtension(t *testing.T) {
	data, s, d := compileSample(t, testModule)
	lock := string(s.lock())
	if !strings.Contains(lock, digest([]byte(testModule))+"  fixtures/nonstandard.smi.ext") || strings.Contains(lock, "unrelated") {
		t.Fatal(lock)
	}
	var buf bytes.Buffer
	if err := export(&buf, []string{"EXAMPLE-TEST-MIB"}, data, d); err != nil {
		t.Fatalf("export: %v, issues %v", err, d.issues)
	}
	var objects []mib.Object
	if err := json.Unmarshal(buf.Bytes(), &objects); err != nil {
		t.Fatal(err)
	}
	extended, err := (schema.Catalog{}).Extend(objects)
	if err != nil {
		t.Fatalf("extension rejected: %v", err)
	}
	if _, err = extended.Resolve("EXAMPLE-TEST-MIB::testState"); err != nil {
		t.Fatal(err)
	}
	lookup := func(name string) mib.Object {
		for _, o := range objects {
			if o.Name == name {
				return o
			}
		}
		t.Fatalf("missing %s in %+v", name, objects)
		return mib.Object{}
	}
	scalar := lookup("testLabel")
	if scalar.OID != "1.3.6.1.4.1.424242.1" || scalar.Kind != "scalar" || scalar.Access != "ReadWrite" || !slices.Equal(scalar.Ranges, [][2]int64{{0, 16}}) {
		t.Fatalf("label %+v", scalar)
	}
	col := lookup("testState")
	if col.Enums["down"] != 2 || !col.Column || len(col.Indexes) != 2 || !col.Indexes[1].Implied || col.Indexes[0].Name != "testIndex" || col.Indexes[1].Syntax != "OCTET STRING" {
		t.Fatalf("state %+v", col)
	}
	if err := export(&buf, []string{"UNKNOWN"}, data, d); err == nil {
		t.Error("export accepted missing module")
	}
	meta, a, err := generate(data, "test")
	if err != nil {
		t.Fatal(err)
	}
	again, b, err := generate(data, "test")
	if err != nil {
		t.Fatal(err)
	}
	if len(a) == 0 || !bytes.Equal(a, b) || !bytes.Equal(meta, again) {
		t.Fatal("non-deterministic output")
	}
}

func TestIncompleteIndexAndDuplicateName(t *testing.T) {
	for _, tc := range []struct{ src, blocked string }{
		{strings.Replace(testModule, "testIndex, IMPLIED", "missingIndex, IMPLIED", 1), "testState"},
		{strings.Replace(testModule, "testRoot OBJECT", "testLabel OBJECT IDENTIFIER ::= { enterprises 42111 }\ntestRoot OBJECT", 1), "testLabel"},
	} {
		data, _, d := compileSample(t, tc.src)
		for _, o := range data["EXAMPLE-TEST-MIB"] {
			if o.Name == tc.blocked {
				t.Fatalf("exported invalid %s", tc.blocked)
			}
		}
		var buf bytes.Buffer
		if err := export(&buf, []string{"EXAMPLE-TEST-MIB"}, data, d); err == nil || buf.Len() != 0 {
			t.Errorf("incomplete module %s exported", tc.blocked)
		}
	}
}

func TestSourceSelection(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "foo", testModule)
	writeFile(t, dir, "bar", testModule)
	s := newSource()
	if err := s.scan(dir, "local/"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Find("EXAMPLE-TEST-MIB"); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("accepted ambiguous module")
	}
	writeFile(t, dir, "pointer", "version https://git-lfs.github.com/spec/v1\n")
	if err := s.scan(dir, "local/"); err == nil {
		t.Fatal("accepted LFS pointer")
	}
	if _, err := supplementPath([]string{dir, dir}, "foo"); err == nil {
		t.Fatal("duplicate path accepted")
	}
	if _, err := supplementPath([]string{dir}, "missing"); err == nil {
		t.Fatal("missing path accepted")
	}
}

func TestSupplementIntegrity(t *testing.T) {
	const name = "EXAMPLE-TEST-MIB"
	dir := t.TempDir()
	t.Chdir(dir)
	writeFile(t, dir, "module.mib", testModule)
	manifest := "module,file,sha256,url\n" + name + ",module.mib," + digest([]byte(testModule)) + ",https://example.org/module.mib\n"
	writeFile(t, dir, "supplements.csv", manifest)
	s := newSource()
	got, err := s.supplement([]string{dir})
	if err != nil || !slices.Equal(got, []string{name}) {
		t.Fatalf("pinned supplement: %v, %v", got, err)
	}
	if !bytes.Contains(s.lock(), []byte("extra/module.mib")) {
		t.Error("additional source omitted from lock")
	}
	writeFile(t, dir, "module.mib", testModule+"\n")
	if _, err = newSource().supplement([]string{dir}); err == nil {
		t.Error("content changed without a new digest")
	}
	writeFile(t, dir, "supplements.csv", strings.Replace(manifest, ",module.mib,", ",../module.mib,", 1))
	if _, err = newSource().supplement([]string{dir}); err == nil {
		t.Error("non-local path accepted")
	}
}

func TestFixedSelection(t *testing.T) {
	raw, err := os.ReadFile("modules.txt")
	if err != nil {
		t.Fatal(err)
	}
	names := strings.Fields(string(raw))
	if !slices.IsSorted(names) || len(names) != len(slices.Compact(slices.Clone(names))) {
		t.Fatal("module list is not sorted and unique")
	}
	actual := mib.Modules()
	for _, name := range names {
		if name != "STEELFUSIN-MIB" && !slices.Contains(actual, name) {
			t.Errorf("declared module %s not compiled", name)
		}
	}
	for _, name := range []string{"LIGO-GENERIC-MIB", "LIGO-WIRELESS-MIB", "LIGOWAVE-MIB", "TACHYON-MIB", "SYNOLOGY-SYSTEM-MIB"} {
		if !slices.Contains(actual, name) {
			t.Errorf("supplement %s not compiled", name)
		}
	}
}
