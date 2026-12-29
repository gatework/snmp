package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	"github.com/gatework/snmp/internal/mib"
)

// The source locks live in the generator module. Go omits this directory
// when it builds a module zip for consumers of the library.
func TestSourceLock(t *testing.T) {
	t.Parallel()
	var parts [][]byte
	for _, name := range []string{"sources.lock", "modules.txt", "supplements.csv"} {
		data, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		parts = append(parts, data)
	}
	sum := sha256.Sum256(bytes.Join(parts, []byte{0}))
	metadata, err := os.ReadFile("../../mib/manifest.json")
	if err != nil {
		t.Fatal(err)
	}
	var meta mib.Manifest
	if err := json.Unmarshal(metadata, &meta); err != nil {
		t.Fatal(err)
	}
	if meta.Source != hex.EncodeToString(sum[:]) {
		t.Fatal("generator inputs changed without rebuilding MIB directory")
	}
}
