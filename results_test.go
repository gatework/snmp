package snmp_test

import (
	"encoding/json"
	"errors"
	"maps"
	"os"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gatework/snmp"
)

func TestReportPages(t *testing.T) {
	r := newSnapshotReader(72)
	c := openClient(t, r)
	s, err := c.Device().Collect(t.Context(), snmp.CollectionQuery{Learning: &snmp.LearningQuery{}})
	if err != nil {
		t.Fatal(err)
	}
	before := maps.Clone(r.walks)
	report := s.MACReport()
	request := snmp.PageRequest{Device: "device", Snapshot: "session-1"}
	first, err := report.Page(request)
	if err != nil || len(first.Rows) != 25 || first.Next == "" || len(first.Rows[0].VLANs) != 1 {
		t.Fatal(err, first)
	}
	first.Rows[0].VLANs[0] = 101
	again, err := report.Page(request)
	if err != nil || again.Rows[0].VLANs[0] != 100 {
		t.Fatal(again, err)
	}
	request.Cursor = first.Next
	for _, invalid := range []snmp.PageRequest{
		{Device: "other", Snapshot: request.Snapshot, Cursor: first.Next},
		{Device: request.Device, Snapshot: "new", Cursor: first.Next},
		{Device: request.Device, Snapshot: request.Snapshot, Limit: 101},
	} {
		if _, err := report.Page(invalid); !errors.Is(err, snmp.ErrPage) {
			t.Fatal(invalid, err)
		}
	}
	if _, err := s.PortReport(1, false).Page(request); !errors.Is(err, snmp.ErrPage) {
		t.Fatal(err)
	}
	second, err := report.Page(request)
	if err != nil || len(second.Rows) != 25 || second.Rows[0].IfIndex != 26 || second.Next == "" {
		t.Fatal(second, err)
	}
	request.Cursor = second.Next
	third, err := report.Page(request)
	if err != nil || len(third.Rows) != 22 || third.Rows[0].IfIndex != 51 || third.Next != "" {
		t.Fatal(third, err)
	}
	if !maps.Equal(before, r.walks) {
		t.Fatal("paged query performed I/O")
	}
}

func TestOversizeRowsAdvanceCursor(t *testing.T) {
	// Exercise the paging boundary directly. IF-MIB rejects these
	// intentionally oversized fields before a port snapshot is built.
	report := snmp.MethodReport("method.read", "ports.name", time.Unix(123, 0), snmp.Complete, []snmp.ResultRow{
		{Kind: "value", IfIndex: 1, Summary: strings.Repeat("x", 70000)},
		{Kind: "value", IfIndex: 2, Summary: strings.Repeat("&", 7000)},
		{Kind: "value", IfIndex: 3, Summary: strings.Repeat("&", 7000)},
	})
	req := snmp.PageRequest{Device: "asset", Snapshot: "one"}
	for i := 2; i <= 3; i++ {
		page, err := report.Page(req)
		raw, e := json.Marshal(page)
		if err != nil || e != nil || len(raw) > 65536 || len(page.Rows) != 1 || page.Rows[0].IfIndex != snmp.IfIndex(i) {
			t.Fatalf("page %d, size %d, err %v %v", i, len(raw), err, e)
		}
		if (i == 2) != (page.Next != "") || (i == 2) != slices.Contains(page.Issues, "row_too_large") {
			t.Fatal("wrong cursor/coverage")
		}
		req.Cursor = page.Next
	}
}

func TestReviewProjection(t *testing.T) {
	data, err := os.ReadFile("cmd/snmp/testdata/alias.json")
	if err != nil {
		t.Fatal(err)
	}
	plan, err := snmp.ParsePlanContext(t.Context(), data)
	if err != nil {
		t.Fatal(err)
	}
	page, err := snmp.ReviewPlan(plan, false)
	if err != nil || page.Snapshot != plan.Digest() || page.Rows[1].IfIndex != 1 {
		t.Fatal(err, page)
	}
	raw, err := json.Marshal(page)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"desk-", "invalid:161", "preconditions", "community"} {
		if strings.Contains(string(raw), s) {
			t.Fatalf("leaked %q", s)
		}
	}
}

func TestResultSchemaMatchesPublicFields(t *testing.T) {
	type definition struct {
		Properties           map[string]json.RawMessage
		AdditionalProperties *bool
	}
	var page definition
	if err := json.Unmarshal(snmp.ResultSchema(), &page); err != nil {
		t.Fatal(err)
	}
	var rows struct{ Items definition }
	if err := json.Unmarshal(page.Properties["rows"], &rows); err != nil {
		t.Fatal(err)
	}
	for typ, def := range map[reflect.Type]definition{reflect.TypeFor[snmp.ResultPage](): page, reflect.TypeFor[snmp.ResultRow](): rows.Items} {
		if def.AdditionalProperties == nil || *def.AdditionalProperties || len(def.Properties) != typ.NumField() {
			t.Fatal(typ, def)
		}
		for f := range typ.Fields() {
			name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
			if _, ok := def.Properties[name]; !ok {
				t.Fatal(typ, name)
			}
		}
	}
}

func TestConcurrentDetachedEndpoints(t *testing.T) {
	s, err := openClient(t, endpointReader()).Device().Collect(t.Context(), snmp.CollectionQuery{Endpoints: &snmp.EndpointQuery{}})
	if err != nil {
		t.Fatal(err)
	}
	var workers sync.WaitGroup
	for range 8 {
		workers.Go(func() {
			for range 32 {
				loc := s.Endpoints().LookupMAC([6]byte{0, 1, 2, 3, 0, 1})
				if len(loc.Neighbors) != 1 || loc.Neighbors[0].PortID.Value[0] != 0 {
					t.Error("aliased neighbor")
					return
				}
				loc.Neighbors[0].PortID.Value[0] = 255
				loc.Candidates[0].Evidence[0] = snmp.ReasonTrunk
			}
		})
	}
	workers.Wait()
}
