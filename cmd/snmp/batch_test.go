package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/gatework/snmp"
)

var updateBatch = flag.Bool("update-batch-fixture", false, "refresh the synthetic MCP recording from the three offline switches")

func TestBatchRecording(t *testing.T) {
	var q snmp.CollectionQuery
	for _, name := range batchNames() {
		q.Methods = append(q.Methods, snmp.MethodQuery{Name: name})
	}
	rows, err := collectDemo(t.Context(), q)
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.MarshalIndent(rows, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	data = append(data, '\n')
	if *updateBatch {
		if err := os.WriteFile("testdata/batch.json", data, 0o600); err != nil {
			t.Fatal(err)
		}
		return
	}
	if !bytes.Equal(data, batchRecording) {
		t.Fatal("recording changed; inspect and run go test ./cmd/snmp -run '^TestBatchRecording$' -args -update-batch-fixture")
	}
}

func batchCLI(t *testing.T, args string, want int) batchPage {
	t.Helper()
	var out, diag bytes.Buffer
	status := run(t.Context(), strings.Fields("batch "+args+" --output json"), nil, &out, &diag)
	var page batchPage
	if err := json.Unmarshal(out.Bytes(), &page); err != nil || status != want || diag.Len() != 0 || page.Version != 1 || page.Counts.Devices != 3 {
		t.Fatalf("%q status=%d err=%v stdout=%s stderr=%s", args, status, err, &out, &diag)
	}
	return page
}

func TestBatchCLI(t *testing.T) {
	t.Parallel()
	for _, domain := range []string{"inventory", "learning", "bindings"} {
		p := batchCLI(t, domain, 0)
		if p.Operation != "batch."+domain || p.Counts.Complete != 3 || len(p.Rows) < 3 || p.Counts.WithValues != nil {
			t.Fatal(p)
		}
	}
	duplex := batchCLI(t, "read ports.duplex", 0)
	if duplex.Counts.WithValues == nil || *duplex.Counts.WithValues != 2 {
		t.Fatal(duplex)
	}
	for i, id := range batchDevices() {
		if duplex.Rows[i].Device != id || duplex.Rows[i].Stage != snmp.MethodReading {
			t.Fatal(duplex.Rows)
		}
	}
	a, b, c := duplex.Rows[0], duplex.Rows[1], duplex.Rows[2]
	if a.Index != "12" || b.Index != "12" || a.SourceIndex != "2.7" || b.SourceIndex != "12.3" ||
		a.Source != "CISCO-STACK-MIB::portDuplex" || b.Source != "MAU-MIB::ifMauType" ||
		a.Summary != "full" || b.Summary != "full" || a.Attempts[0].Completion != "unsupported" ||
		a.Attempts[0].Fallback != "unsupported" || b.Attempts[0].Fallback != "unsupported" ||
		c.State != "empty" || c.Completion != "complete" {
		t.Fatal(duplex)
	}
	partial := batchCLI(t, "read IF-MIB::ifInErrors", 3)
	if partial.Counts.Partial != 1 || partial.Counts.WithValues == nil || *partial.Counts.WithValues != 3 ||
		partial.Rows[2].Summary != "0" || partial.Rows[2].Issue != "incomplete" {
		t.Fatal(partial)
	}
	for _, method := range []string{"IF-MIB::ifName --index 12", "1.3.6.1.2.1.31.1.1.1.1.12"} {
		exact := batchCLI(t, "read "+method, 0)
		if len(exact.Rows) != 3 || exact.Rows[2].State != "absent" || exact.Rows[0].Summary != "Gi0/12" || exact.Rows[0].Platform != "" {
			t.Fatal(exact)
		}
	}
	prefix := batchCLI(t, "read Q-BRIDGE-MIB::dot1qTpFdbPort --prefix 7", 0)
	if len(prefix.Rows) != 3 || prefix.Rows[0].Index != "7.0.17.34.51.68.85" {
		t.Fatal(prefix)
	}
	unknown := batchCLI(t, "read MISSING-MIB::undefined", 1)
	if unknown.Counts.Failed != 3 || unknown.Rows[0].Stage != snmp.MethodBinding || unknown.Counts.WithValues == nil || *unknown.Counts.WithValues != 0 {
		t.Fatal(unknown)
	}
}

func TestBatchMethodOutcomes(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		err   error
		want  snmp.DeviceStatus
		issue string
	}{
		{snmp.ErrIncomplete, snmp.DeviceFailed, "incomplete"},
		{context.DeadlineExceeded, snmp.DeviceFailed, "timeout"},
		{errors.Join(context.Canceled, snmp.ErrIncomplete), snmp.DeviceCanceled, "canceled"},
	} {
		m := snmp.MethodResult{
			Stage: snmp.MethodReading, Err: tc.err,
			Sample: snmp.Sample[[]snmp.MethodRow]{Completion: snmp.Partial},
		}
		rows := methodBatchRows(batchRow{Device: "edge-01", State: "unknown"}, m)
		if len(rows) != 1 || rows[0].State == "empty" || rows[0].Status != tc.want || rows[0].Issue != tc.issue || rows[0].Completion != "partial" {
			t.Fatal(tc, rows)
		}
		summary, counts := summarizeBatch("batch.summary", rows)
		if summary[0].Status != tc.want || counts.Partial != 0 || counts.Failed+counts.Canceled != 1 || counts.WithValues == nil || *counts.WithValues != 0 {
			t.Fatal(tc, summary, counts)
		}
	}
}

func TestBatchReasons(t *testing.T) {
	t.Parallel()
	for err, want := range map[error]string{
		snmp.ErrNoSuchObject: "no_such_object", snmp.ErrReadRestricted: "restricted",
		errors.Join(snmp.ErrTransport, snmp.ErrRequestTimeout):   "request_timeout",
		errors.Join(snmp.ErrTransport, snmp.ErrProtocolRejected): "protocol_rejected",
		errors.Join(snmp.ErrIncomplete, snmp.ErrTransport):       "transport",
		snmp.ErrUnsupported: "unsupported", snmp.ErrMissing: "missing",
	} {
		if got := batchIssue(fmt.Errorf("secret-canary: %w", err)); got != want {
			t.Fatal(got, want)
		}
	}
	rows := methodBatchRows(batchRow{}, snmp.MethodResult{
		Stage:    snmp.MethodReading,
		Attempts: []snmp.MethodAttempt{{NoSuchInstance: true}, {NoSuchInstance: false}},
	})
	if !rows[0].Attempts[0].NoSuchInstance || rows[0].Attempts[1].NoSuchInstance {
		t.Fatal(rows)
	}
}

func TestBatchDerivedForwarding(t *testing.T) {
	t.Parallel()
	const port = "Q-BRIDGE-MIB::dot1qTpFdbPort"
	derived := batchCLI(t, "read switching.forwarding", 0)
	direct := batchCLI(t, "read "+port, 0)
	for i, row := range derived.Rows {
		if !row.Derived || row.Summary != "1" || row.Source != port || row.State != "present" ||
			direct.Rows[i].Derived || direct.Rows[i].Summary != "9" || direct.Rows[i].Index != row.SourceIndex {
			t.Fatal(row, direct.Rows[i])
		}
	}
	var out bytes.Buffer
	if err := derived.table(&out); err != nil || !strings.Contains(out.String(), "1 (derived)") {
		t.Fatal(err, &out)
	}
}

func TestLongNumericInstance(t *testing.T) {
	t.Parallel()
	// IP-MIB::ipAddressIfIndex with an InetAddressType and a 70-octet key.
	key := "16.70" + strings.Repeat(".120", 70)
	name := "1.3.6.1.2.1.4.34.1.3." + key
	p := batchCLI(t, "read "+name, 0)
	if p.Rows[0].Source != "IP-MIB::ipAddressIfIndex" || string(p.Rows[0].SourceIndex) != key || p.Rows[0].State != "absent" {
		t.Fatal(p)
	}
	var out, diag bytes.Buffer
	if code := run(t.Context(), []string{"method", "read", name}, nil, &out, &diag); code != 0 || !strings.Contains(out.String(), "IP-MIB::ipAddressIfIndex") {
		t.Fatal(code, &out, &diag)
	}
}

func TestBatchCLIPaging(t *testing.T) {
	t.Parallel()
	first := batchCLI(t, "read ports.duplex --limit 1", 0)
	next := batchCLI(t, "read ports.duplex --limit 1 --cursor "+first.Next, 0)
	if first.Snapshot != next.Snapshot || first.Next == "" || len(next.Rows) != 1 || next.Rows[0].Device != "switch-02" {
		t.Fatal(first, next)
	}
	var out, diag bytes.Buffer
	mismatch := []string{"batch", "read", "ports.duplex", "--index", "12", "--cursor", first.Next}
	if code := run(t.Context(), mismatch, nil, &out, &diag); code != exitUsage || out.Len() != 0 || diag.String() != "snmp: invalid batch cursor for this query\n" {
		t.Fatal(code, &out, &diag)
	}
	diag.Reset()
	if code := run(t.Context(), []string{"batch", "read", "ports.duplex"}, nil, &out, &diag); code != 0 || !strings.Contains(out.String(), "SOURCE INDEX") || !strings.Contains(out.String(), "3 complete") || !strings.Contains(out.String(), "2 with values") {
		t.Fatal(code, &out, &diag)
	}
	for _, args := range []string{
		"read", "read --device switch-01 ports.duplex", "read 1.3.bad", "results", "summary", "inventory --community secret-canary",
		"read ports.duplex --index 12 --prefix 1", "bindings --limit 101", "read IF-MIB::ifName --prefix 01",
	} {
		out.Reset()
		diag.Reset()
		if code := run(t.Context(), strings.Fields("batch "+args), nil, &out, &diag); code != exitUsage || out.Len() != 0 || strings.Contains(diag.String(), "secret-canary") {
			t.Fatalf("%s code=%d out=%s err=%s", args, code, &out, &diag)
		}
	}
}

func TestMCPBatchFrozen(t *testing.T) {
	t.Parallel()
	req := handshake + `{"jsonrpc":"2.0","method":"tools/call","id":1,"params":{"name":"batch.summary"}}
{"jsonrpc":"2.0","method":"tools/call","id":2,"params":{"name":"batch.results","arguments":{"device":"switch-02","name":"ports.duplex"}}}
{"jsonrpc":"2.0","method":"tools/call","id":3,"params":{"name":"batch.results","arguments":{"name":"IF-MIB::ifInErrors"}}}
`
	replies := exchange(t, req)
	if len(replies) != 4 {
		t.Fatal(replies)
	}
	for i, r := range replies[1:] {
		var result structuredResult[batchPage]
		if err := json.Unmarshal(r.Result, &result); err != nil || r.Error != nil || result.IsError || result.Structured == nil {
			t.Fatalf("%d error=%v %v %s", i, err, r.Error, r.Result)
		}
		page := result.Structured
		if page.Counts.WithValues == nil || *page.Counts.WithValues != page.Counts.Devices {
			t.Fatal(page)
		}
		encoded, err := json.Marshal(page)
		if err != nil || len(result.Content) != 1 || result.Content[0].Text != string(encoded) {
			t.Fatal(i, result)
		}
		switch i {
		case 0:
			if page.Completion != "partial" || page.Counts.Partial != 1 || len(page.Rows) != 3 || page.Rows[2].Status != snmp.DevicePartial {
				t.Fatal(page)
			}
		case 1:
			if page.Completion != "complete" || page.Counts.Devices != 1 || len(page.Rows) != 1 || page.Rows[0].Source != "MAU-MIB::ifMauType" {
				t.Fatal(page)
			}
		case 2:
			if page.Counts.Partial != 1 || page.Rows[2].State != "present" || page.Rows[2].Issue != "incomplete" {
				t.Fatal(page)
			}
		}
	}
}

func TestMCPBatchAuthorization(t *testing.T) {
	t.Parallel()
	params := []string{
		`{"name":"batch.read","arguments":{"name":"ports.duplex"}}`,
		`{"name":"batch.inventory"}`, `{"name":"batch.collect"}`,
		`{"name":"batch.results","arguments":{"name":"1.3.6.1.2.1.31.1.1.1.1"}}`,
		`{"name":"batch.results","arguments":{"name":"ifName"}}`,
		`{"name":"batch.results","arguments":{"name":"ports.name"}}`,
		`{"name":"batch.summary","arguments":{"target":"secret-canary"}}`,
		`{"name":"batch.results","arguments":{"device":"secret-canary"}}`,
	}
	var requests strings.Builder
	requests.WriteString(handshake)
	for i, param := range params {
		fmt.Fprintf(&requests, "{\"jsonrpc\":\"2.0\",\"method\":\"tools/call\",\"id\":%d,\"params\":%s}\n", i, param)
	}
	responses := exchange(t, requests.String())
	if len(responses) != len(params)+1 {
		t.Fatal(responses)
	}
	for i, r := range responses[1:] {
		if r.Error == nil && !bytes.Contains(r.Result, []byte(`"isError":true`)) {
			t.Fatalf("%s: %s", params[i], r.Result)
		}
	}
}

func TestFrozenBatchCursor(t *testing.T) {
	t.Parallel()
	b, err := loadBatch()
	if err != nil {
		t.Fatal(err)
	}
	b.rows = append(b.rows, batchRow{Device: "unpublished", Name: "ports.duplex", Status: snmp.DeviceFailed})
	a := arguments{Name: "ports.duplex", Limit: 1}
	p, err := b.page("batch.results", a)
	if err != nil || p.Next == "" || p.Counts.Devices != 3 || p.Counts.WithValues == nil || *p.Counts.WithValues != 2 {
		t.Fatal(p, err)
	}
	a.Cursor = p.Next
	p2, err := b.page("batch.results", a)
	if err != nil || p2.Snapshot != p.Snapshot || p2.Rows[0].Device != "switch-02" {
		t.Fatal(p2, err)
	}
	for _, change := range []arguments{
		{Name: "IF-MIB::ifName", Limit: 1, Cursor: a.Cursor},
		{Name: "ports.duplex", Device: "switch-01", Limit: 1, Cursor: a.Cursor},
	} {
		if _, err := b.page("batch.results", change); !errors.Is(err, snmp.ErrPage) {
			t.Fatal(err)
		}
	}
	b.revision = "reauthorized"
	if _, err := b.page("batch.results", a); !errors.Is(err, snmp.ErrPage) {
		t.Fatal(err)
	}
	if batchIssue(errors.Join(context.DeadlineExceeded, errors.New("secret-canary"))) != "timeout" {
		t.Fatal("raw error leaked")
	}
}
