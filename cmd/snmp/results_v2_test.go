package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/gatework/snmp"
)

func runPage(t *testing.T, args string, ok bool) []byte {
	t.Helper()
	var out, diag bytes.Buffer
	code := run(t.Context(), strings.Fields(args+" --output json"), nil, &out, &diag)
	if ok && (code != 0 || diag.Len() != 0 || !json.Valid(out.Bytes())) || !ok && (code == 0 || out.Len() > 0 || diag.Len() == 0) {
		t.Fatalf("command %q code %d stdout %d bytes stderr %s", args, code, out.Len(), &diag)
	}
	return out.Bytes()
}

func TestResultVersionSelection(t *testing.T) {
	t.Parallel()
	var page snmp.ResultPageV2
	raw := runPage(t, "method read switching.forwarding --result-version 2", true)
	if err := json.Unmarshal(raw, &page); err != nil || page.Version != 2 || len(page.Rows) != 1 {
		t.Fatal(err, page)
	}
	r := page.Rows[0]
	if r.Status != snmp.DeviceComplete || r.Completion != "complete" || r.SourceIndex == "" || !r.Derived || r.CatalogVersion == "" || r.RulesVersion == "" || len(r.Attempts) == 0 {
		t.Fatal(r)
	}
	var batch batchPage
	raw = runPage(t, "batch read ports.duplex --result-version 2", true)
	if err := json.Unmarshal(raw, &batch); err != nil || batch.Version != 2 || len(batch.Rows) != 3 {
		t.Fatal(err, batch)
	}
	first := batch.Rows[0]
	if first.SourceIndex != "2.7" || first.Index != "12" || first.CatalogVersion == "" || first.RulesVersion == "" {
		t.Fatal(first)
	}
	for _, cmd := range []string{"method read ports.name", "batch read ports.duplex"} {
		raw = runPage(t, cmd+" --limit 1", true)
		var header struct {
			Version int
			Next    string
		}
		if err := json.Unmarshal(raw, &header); err != nil || header.Version != 1 || header.Next == "" || bytes.Contains(raw, []byte("catalog_version")) || bytes.Contains(raw, []byte("rules_version")) {
			t.Fatal(err, string(raw))
		}
		runPage(t, cmd+" --cursor "+header.Next+" --result-version 2", false)
		runPage(t, cmd+" --result-version 3", false)
	}
}

func TestDiagnosticCLI(t *testing.T) {
	t.Parallel()
	var page snmp.ResultPageV2
	raw := runPage(t, "port rates --if-index 1", true)
	if err := json.Unmarshal(raw, &page); err != nil || page.Version != 2 || page.Completion != "complete" || len(page.Rows) != 13 {
		t.Fatal(err, len(page.Rows))
	}
	traffic := page.Rows[0].Counter
	if traffic.PreviousValue != "9007199254740993" || traffic.Delta != "60000" || *traffic.BitsPerSecond != 8000 || *traffic.PerSecond != 1000 || traffic.IntervalSeconds != 60 {
		t.Fatal(traffic)
	}
	if traffic.MaxBitsPerSecond != "1000000000" || traffic.MaxEventsPerSecond != "" || traffic.MinIntervalSeconds != 60 || traffic.MaxIntervalSeconds != 60 || traffic.Guard.StartUptime != "16000" || traffic.PreviousGuard.EndUptime != "10000" || traffic.Guard.EndDiscontinuity != "0" || traffic.IdentityMatch == nil || !*traffic.IdentityMatch {
		t.Fatal(traffic)
	}
	zero := page.Rows[9].Counter
	if zero.MaxEventsPerSecond != "10000000" || zero.MaxBitsPerSecond != "" || zero.Width != 32 || zero.Value != "0" || zero.Delta != "0" || zero.PerSecond == nil || *zero.PerSecond != 0 || zero.BitsPerSecond != nil {
		t.Fatal(zero)
	}
	raw = runPage(t, "port rates --if-index 2 --limit 1", true)
	var unknown snmp.ResultPageV2
	if err := json.Unmarshal(raw, &unknown); err != nil || len(unknown.Rows) != 1 || unknown.Next == "" {
		t.Fatal(err)
	}
	r := unknown.Rows[0]
	if r.State != "unknown" || r.Counter.Reason != "missing_bound" || r.Counter.PerSecond != nil || r.Counter.Delta != "" || r.Counter.Value == "" || r.Counter.PreviousValue == "" {
		t.Fatal(r)
	}
	for _, cmd := range []string{"port rates --if-index 1 --cursor " + unknown.Next, "port counters --if-index 2 --cursor " + unknown.Next, "port rates --result-version 1", "port counters --if-index 3", "port rates --device switch-02"} {
		runPage(t, cmd, false)
	}
}

func TestFrozenCounterTools(t *testing.T) {
	t.Parallel()
	// A nil service client rules out any path to a new observation.
	server := mcpServer{service: &service{}}
	call := func(name string, args string) *rpcResponse {
		t.Helper()
		return server.call(t.Context(), json.RawMessage("1"), []byte(`{"name":"`+name+`","arguments":`+args+`}`))
	}
	for _, name := range []string{"port.counters", "port.rates"} {
		response := call(name, `{"device":"edge-01","if_index":1,"limit":1}`)
		result, ok := response.Result.(structuredResult[snmp.ResultPageV2])
		if !ok || result.IsError || result.Structured == nil || result.Structured.Version != 2 || len(result.Structured.Rows) != 1 || result.Structured.Next == "" {
			t.Fatal(response.Error)
		}
		if result.Structured.Rows[0].Counter.Value != "9007199254800993" {
			t.Fatal(result.Structured)
		}
		for _, bad := range []string{`{"device":"elsewhere"}`, `{"if_index":3}`, `{"sample":1}`, `{"max_bits_per_second":1}`, `{"cursor":"untrusted"}`, `{"result_version":1}`} {
			res := call(name, bad)
			result, ok := res.Result.(structuredResult[snmp.ResultPageV2])
			if res.Error == nil && (!ok || !result.IsError || result.Structured != nil) {
				t.Errorf("accepted %s %s", name, bad)
			}
		}
	}
}

func TestBatchDomainEvidence(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"learning", "bindings"} {
		var page batchPage
		if err := json.Unmarshal(runPage(t, "batch "+name+" --result-version 2", true), &page); err != nil || len(page.Rows) == 0 {
			t.Fatal(name, err)
		}
		for _, row := range page.Rows {
			if row.Source == "" || row.SourceIndex == "" || row.SourceIndex != row.Index {
				t.Errorf("%s dropped native key for %s: index=%q, source_index=%q", name, row.Device, row.Index, row.SourceIndex)
			}
		}
		for _, row := range batchCLI(t, name, 0).Rows {
			if row.SourceIndex != "" {
				t.Fatalf("changed v1 output for %s: %+v", name, row)
			}
		}
	}
}

func TestBatchOversizeDoesNotBlockOtherDevices(t *testing.T) {
	t.Parallel()
	makeRow := func(id, value string) batchRow {
		return batchRow{Device: id, Status: snmp.DeviceComplete, Completion: "complete", Kind: "value", Name: "ports.name", State: "present", Summary: value}
	}
	rows := []batchRow{makeRow("west", "ok"), makeRow("east", strings.Repeat("&", 15000)), makeRow("south", "ok")}
	args := arguments{Limit: 1}
	for i := range rows {
		page, err := makeBatchPage("batch.read", "authorized", rows, args)
		raw, marshalErr := json.Marshal(page)
		if err != nil || marshalErr != nil || len(raw) > 65536 || len(page.Rows) != 1 {
			t.Fatal(i, err, marshalErr, len(raw))
		}
		if page.Completion != "partial" || page.Counts.Partial != 1 || page.Counts.Complete != 2 || page.Counts.WithValues == nil || *page.Counts.WithValues != 2 {
			t.Errorf("inconsistent counts on page %d: %+v", i, page.Counts)
		}
		row := page.Rows[0]
		if row.Device != rows[i].Device || i == 1 && (row.Issue != "row_too_large" || row.Kind != "coverage" || row.Status != snmp.DevicePartial || row.State != "unknown") {
			t.Fatal(i, row.Device, row.Issue, row.Kind, row.Status, row.State)
		}
		if (i == 2) != (page.Next == "") {
			t.Fatal(i, page.Next)
		}
		args.Cursor = page.Next
	}
	if len(rows[1].Summary) != 15000 {
		t.Fatal("mutated recorded value")
	}
}

func TestBatchDomainPagePropagatesOversize(t *testing.T) {
	t.Parallel()
	report := snmp.MethodReport("mac.list", "fixture", demoReader{}.SnapshotTime(), snmp.Complete, []snmp.ResultRow{
		{Kind: "forwarding", Summary: strings.Repeat("x", 70000)},
		{Kind: "forwarding", Summary: "kept"},
	})
	base := batchRow{Device: "west", Status: snmp.DeviceComplete, State: "unknown", Kind: "coverage"}
	for _, version := range []int{1, 2} {
		rows, err := domainBatchRows(report, base, version)
		if err != nil || len(rows) != 2 || rows[0].Summary != "kept" || rows[1].Issue != "row_too_large" || rows[1].Kind != "coverage" {
			t.Fatal(version, err, len(rows))
		}
		_, counts := summarizeBatch("batch.learning", rows)
		if counts.Partial != 1 || counts.Complete != 0 {
			t.Fatal(version, counts)
		}
	}
}

func TestFrozenBatchOwnsAttempts(t *testing.T) {
	t.Parallel()
	b, err := loadBatch()
	if err != nil {
		t.Fatal(err)
	}
	args := arguments{Name: "ports.duplex", Limit: 1}
	p, err := b.page("batch.results", args)
	if err != nil || p.Next == "" || len(p.Rows[0].Attempts) == 0 {
		t.Fatal(err, p)
	}
	p.Rows[0].Attempts[0].Issue = "modified"
	again, err := b.page("batch.results", args)
	if err != nil || p.Snapshot != again.Snapshot || again.Rows[0].Attempts[0].Issue == "modified" {
		t.Fatal("page mutated recording", err)
	}
	args.Cursor = p.Next
	if _, err := b.page("batch.results", args); err != nil {
		t.Fatal(err)
	}
}
