package change

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
	"testing"

	"github.com/gatework/snmp/internal/mib"
	"github.com/gatework/snmp/internal/model"
)

var updateReviewFixture = flag.Bool("update-review-fixture", false, "regenerate the synthetic offline plan in cmd/snmp/testdata")

func TestReviewFixture(t *testing.T) {
	const path = "../../cmd/snmp/testdata/alias.json"
	f := newFixture("standard")
	f.values[objectID] = model.Value{Kind: model.ObjectID, OID: "1.3.6.1.4.1.32473.1"}
	f.put(t, ifAlias, "1", octets([]byte("desk-0")))
	d, err := build(t.Context(), f, Endpoint{DriverID: "standard", Target: "edge-01.invalid:161", DeviceID: "edge-01", CatalogVersion: mib.Version()}, "", []Request{{Action: PortAlias, Interface: 1, Text: "desk-1"}})
	if err != nil {
		t.Fatal(err)
	}
	// Only offline examples use a fixed ID. Live planning always creates one.
	d.ID = "00000000000000000000000000000001"
	want, err := json.MarshalIndent(Plan{doc: d}, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	want = append(want, '\n')
	if *updateReviewFixture {
		if err := os.WriteFile(path, want, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatal("review sample changed; verify the policy and run go test ./internal/change -run TestReviewFixture -args -update-review-fixture")
	}
	p, err := ParsePlan(got)
	if err != nil || p.Digest() != d.Digest() {
		t.Fatalf("review fixture: %v", err)
	}
}
