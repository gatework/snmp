package snmp_test

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"os"
	"reflect"
	"slices"
	"strconv"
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

func TestMethodReportOwnsRows(t *testing.T) {
	t.Parallel()
	id := uint32(7)
	inputs := []snmp.ResultRow{{Kind: "value", Zone: &id, VLANs: []snmp.VLANIndex{42}, Evidence: []snmp.LocationReason{"seen"}, Barriers: []snmp.LocationReason{"review"}}}
	report := snmp.MethodReport("method.read", "lab", time.Unix(7, 0), snmp.Complete, inputs)
	mutate := func(row snmp.ResultRow) { *row.Zone = 0; row.VLANs[0] = 0; row.Evidence[0] = ""; row.Barriers[0] = "" }
	mutate(inputs[0])
	req := snmp.PageRequest{Device: "lab", Snapshot: "one"}
	check := func() {
		page, err := report.Page(req)
		if err != nil || len(page.Rows) != 1 {
			t.Error(err)
			return
		}
		r := page.Rows[0]
		if *r.Zone != 7 || r.VLANs[0] != 42 || r.Evidence[0] != "seen" || r.Barriers[0] != "review" {
			t.Error("mutable page", r)
			return
		}
		mutate(r)
	}
	check()
	var wg sync.WaitGroup
	for range 5 {
		wg.Go(check)
	}
	wg.Wait()
}

func TestReportIssueIsolation(t *testing.T) {
	t.Parallel()
	q := snmp.CollectionQuery{Learning: &snmp.LearningQuery{}}
	for i := 1; i <= 2000; i++ {
		q.Methods = append(q.Methods, snmp.MethodQuery{Name: "MISSING-MIB::undefined", Exact: snmp.Index(strconv.Itoa(i))})
	}
	s, err := openClient(t, newSnapshotReader(2)).Device().Collect(t.Context(), q)
	if s == nil || err == nil {
		t.Fatal(err)
	}
	req := snmp.PageRequest{Device: "lab", Snapshot: "one", Limit: 100}
	mac, err := s.MACReport().Page(req)
	if err != nil || len(mac.Rows) != 2 || mac.Completion != "complete" || len(mac.Issues) > 0 {
		t.Fatal(err, mac.Issues)
	}
	var failures int
	report := s.CollectionReport()
	for {
		page, err := report.Page(req)
		raw, e := json.Marshal(page)
		if err != nil || e != nil || len(raw) > 65536 || len(page.Issues) != 1 {
			t.Fatal(err, e, len(raw), len(page.Issues))
		}
		for _, row := range page.Rows {
			if strings.HasPrefix(row.Name, "method/") {
				failures++
			}
		}
		if page.Next == "" {
			break
		}
		req.Cursor = page.Next
	}
	if failures != len(q.Methods) {
		t.Fatal(failures)
	}
}

func TestCollectionReportDeviceBinding(t *testing.T) {
	t.Parallel()
	c := openClient(t, newSnapshotReader(2), snmp.WithDeviceID("west"))
	q := snmp.CollectionQuery{Learning: &snmp.LearningQuery{}, Scopes: []snmp.Scope{{Kind: snmp.VRFScope, Name: "blue"}}}
	s, err := c.Device().Collect(t.Context(), q)
	if !errors.Is(err, snmp.ErrUnsupported) || s == nil {
		t.Fatal(err)
	}
	denied := slices.Collect(s.Scopes())[0]
	for _, report := range []snmp.Report{s.MACReport(), s.CollectionReport(), denied.CollectionReport()} {
		req := snmp.PageRequest{Device: "west", Snapshot: "authorized"}
		if _, err := report.Page(req); err != nil {
			t.Fatal(err)
		}
		req.Device = "east"
		if _, err := report.Page(req); !errors.Is(err, snmp.ErrPage) {
			t.Errorf("v1 accepted a different device: %v", err)
		}
		if _, err := report.PageV2(req); !errors.Is(err, snmp.ErrPage) {
			t.Errorf("v2 accepted a different device: %v", err)
		}
	}
}

func TestReportCursorProtocolBinding(t *testing.T) {
	t.Parallel()
	report := func(protocol string) snmp.Report {
		provider := func(_ context.Context, _ snmp.ContextSpec, use func(snmp.ScopeBinding) error) error {
			return use(snmp.ScopeBinding{Reader: newSnapshotReader(3), Version: snmp.Version2c, ProtocolContext: protocol})
		}
		c := openClient(t, newSnapshotReader(1), snmp.WithDeviceID("west"), snmp.WithContextProvider(provider))
		q := snmp.CollectionQuery{Learning: &snmp.LearningQuery{}, Scopes: []snmp.Scope{{Kind: snmp.VRFScope, Name: "blue"}}}
		s, err := c.Device().Collect(t.Context(), q)
		if err != nil {
			t.Fatal(err)
		}
		child := slices.Collect(s.Scopes())[0]
		if child.ProtocolContext() != protocol {
			t.Fatal(child.ProtocolContext())
		}
		return child.MACReport()
	}
	old, current := report("before"), report("after")
	req := snmp.PageRequest{Device: "west", Snapshot: "same-host-revision", Limit: 1}
	p, err := old.PageV2(req)
	if err != nil || p.Next == "" {
		t.Fatal(p, err)
	}
	req.Cursor = p.Next
	if _, err := old.PageV2(req); err != nil {
		t.Fatal(err)
	}
	if _, err := current.PageV2(req); !errors.Is(err, snmp.ErrPage) {
		t.Fatal("reused a cursor after protocol remapping", err)
	}
}
