package mibcompile

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/gatework/snmp/internal/mib"
)

const sample = `ALPHA-MIB DEFINITIONS ::= BEGIN
IMPORTS OBJECT-TYPE, Integer32, enterprises FROM SNMPv2-SMI;
sampleRoot OBJECT IDENTIFIER ::= { enterprises 59999 }
testTable OBJECT-TYPE
    SYNTAX SEQUENCE OF TestEntry
    MAX-ACCESS not-accessible
    STATUS current
    DESCRIPTION "test table"
    ::= { sampleRoot 1 }
testEntry OBJECT-TYPE
    SYNTAX TestEntry
    MAX-ACCESS not-accessible
    STATUS current
    DESCRIPTION "test entry"
    INDEX { testID, IMPLIED testKey }
    ::= { testTable 1 }
TestEntry ::= SEQUENCE {
    testID Integer32,
    testKey OCTET STRING,
    testState INTEGER
}
testID OBJECT-TYPE
    SYNTAX Integer32 (1..100)
    MAX-ACCESS not-accessible
    STATUS current
    DESCRIPTION "test ID"
    ::= { testEntry 1 }
testKey OBJECT-TYPE
    SYNTAX OCTET STRING (SIZE (1..8))
    MAX-ACCESS not-accessible
    STATUS current
    DESCRIPTION "test key"
    ::= { testEntry 2 }
testState OBJECT-TYPE
    SYNTAX INTEGER { up(1), down(2) }
    MAX-ACCESS read-only
    STATUS current
    DESCRIPTION "test column"
    ::= { testEntry 3 }
END
`

func module(name string, data string) fstest.MapFS {
	return fstest.MapFS{name: &fstest.MapFile{Data: []byte(data)}}
}

func state(t *testing.T, objects []mib.Object, name string) mib.Object {
	t.Helper()
	for _, o := range objects {
		if o.Module == name && o.Name == "testState" {
			return o
		}
	}
	t.Fatalf("missing %s::testState", name)
	return mib.Object{}
}

func TestIsolatedClosures(t *testing.T) {
	files := module("a/input", sample)
	second := strings.NewReplacer("ALPHA", "BETA", ", IMPLIED testKey", "").Replace(sample)
	files["b/input"] = &fstest.MapFile{Data: []byte(second)}
	load := func(names ...string) []mib.Object {
		t.Helper()
		objects, diag, err := Load(t.Context(), files, names, nil)
		if err != nil {
			t.Fatalf("load %v: %v %v", names, err, diag)
		}
		return objects
	}
	const a, b = "ALPHA-MIB", "BETA-MIB"
	both := load(a, b)
	if !reflect.DeepEqual(both, load(b, a)) {
		t.Fatal("order affected definitions")
	}
	x, y := state(t, both, a), state(t, both, b)
	if !reflect.DeepEqual(x, state(t, load(a), a)) || !reflect.DeepEqual(y, state(t, load(b), b)) {
		t.Fatal("unrelated module changed definitions")
	}
	if x.OID != y.OID || x.Table != a+"::testTable" || y.Entry != b+"::testEntry" || len(x.Indexes) != 2 || !x.Indexes[1].Implied || len(y.Indexes) != 1 {
		t.Fatalf("linked unrelated rows: %+v %+v", x, y)
	}
	if x.Source != "a/input" || len(x.SHA256) != 64 || len(x.ImportDigest) != 64 || !slices.Contains(x.Dependencies, "SNMPv2-SMI") || x.Enums["down"] != 2 {
		t.Fatalf("metadata %+v", x)
	}
}

func TestSelection(t *testing.T) {
	files := module("a/foo", sample)
	files["b/foo"] = files["a/foo"]
	const name = "ALPHA-MIB"
	selectModule := func(path string) ([]mib.Object, error) {
		var paths map[string]string
		if path != "" {
			paths = map[string]string{name: path}
		}
		objs, _, err := Load(t.Context(), files, []string{name}, paths)
		return objs, err
	}
	if _, err := selectModule(""); err == nil || !strings.Contains(err.Error(), "ambiguous") {
		t.Fatalf("ambiguous: %v", err)
	}
	if _, err := selectModule("../a/foo"); err == nil {
		t.Fatal("escaped input FS")
	}
	chosen, err := selectModule("b/foo")
	if err != nil || state(t, chosen, name).Source != "b/foo" {
		t.Fatalf("selection %v %v", chosen, err)
	}
	if _, _, err := Load(t.Context(), files, []string{"OTHER-MIB"}, nil); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("missing %v", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, _, err := Load(ctx, files, []string{name}, nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancel %v", err)
	}
}

func TestIncompleteIndexQuarantined(t *testing.T) {
	files := module("a", strings.Replace(sample, "INDEX { testID", "INDEX { missingIndex", 1))
	objects, diag, err := Load(t.Context(), files, []string{"ALPHA-MIB"}, nil)
	if err != nil || len(diag) == 0 {
		t.Fatalf("err %v diagnostics %v", err, diag)
	}
	for _, o := range objects {
		if o.Name == "testState" {
			t.Fatalf("partial INDEX exposed: %+v", o)
		}
	}
}

func TestNetdiscoInputs(t *testing.T) {
	root := os.Getenv("MIB_INPUTS")
	if root == "" {
		t.Skip("MIB_INPUTS not provided")
	}
	if !filepath.IsAbs(root) {
		root = filepath.Join("..", "..", root)
	}
	files := os.DirFS(filepath.Join(root, "snmp-mibs-4065"))
	names := []string{"ARISTA-IF-MIB", "IEEE802171-CFM-MIB", "IEEE8021-SECY-MIB"}
	all, diag, err := Load(t.Context(), files, names, nil)
	if err != nil {
		t.Fatalf("load: %v %v", err, diag)
	}
	found := 0
	for _, o := range all {
		switch o.Name {
		case "aristaIfErrDisabledReason":
			if o.OID != "1.3.6.1.4.1.30065.3.15.1.1.1.10" || o.DisplayHint != "255a" || len(o.Indexes) != 1 || o.Indexes[0].Module != "IF-MIB" || o.Indexes[0].Name != "ifIndex" {
				t.Fatalf("Arista %+v", o)
			}
		case "dot1agCfmStackMacAddress", "secyIfTxMaxKeys":
			if pinned, ok := mib.Lookup(o.Module, o.Name); !ok || !reflect.DeepEqual(pinned.Indexes, o.Indexes) || pinned.Entry != o.Entry || pinned.SHA256 != o.SHA256 {
				t.Fatalf("compiled and embedded differ for %s", o.Name)
			}
		default:
			continue
		}
		found++
	}
	if found != 3 {
		t.Fatalf("found %d symbols", found)
	}
}
