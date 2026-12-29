package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/gatework/snmp"
)

func TestCLIReadOnlyOperations(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ command, operation string }{
		{"device inventory --device edge-01", "device.inventory"},
		{"device collect", "device.collect"},
		{"port observe --if-index 1", "port.observe"},
		{"port observe --port eth1", "port.observe"},
		{"port issues", "port.issues"},
		{"mac list", "mac.list"},
		{"binding list", "binding.list"},
		{"node locate --mac 00:11:22:33:44:55", "node.locate"},
		{"node locate --ip 192.0.2.10", "node.locate"},
		{"change preview --if-index 1 --alias desk-1", "change.preview"},
		{"plan review --file testdata/alias.json", "plan.review"},
	} {
		t.Run(tc.command, func(t *testing.T) {
			t.Parallel()
			var out, diag bytes.Buffer
			args := strings.Fields(tc.command + " --output json")
			code := run(t.Context(), args, strings.NewReader(""), &out, &diag)
			var page snmp.ResultPage
			if err := json.Unmarshal(out.Bytes(), &page); err != nil || code != 0 || diag.Len() != 0 || page.Operation != tc.operation || page.Completion != "complete" || page.Device != "edge-01" || page.Version != 1 || len(page.Rows) == 0 {
				t.Fatalf("status=%d decode=%v stdout=%s stderr=%s", code, err, &out, &diag)
			}
		})
	}
}

func TestCLIUsage(t *testing.T) {
	t.Parallel()
	for _, line := range []string{
		"device inventory --community private", "device collect --limit 101", "device collect --limit 0", "device collect --output yaml",
		"node locate", "node locate --mac bogus", "node locate --ip bad", "node locate --mac 00:11:22:33:44:55 --ip 192.0.2.10",
		"port observe", "port observe --if-index 1 --port eth1", "port observe --if-index -1", "port issues --if-index 2147483648",
		"plan review", "change preview --if-index 1", "change execute --file testdata/alias.json", "plan approve", "mcp --host bogus",
	} {
		var out, diag bytes.Buffer
		if got := run(t.Context(), strings.Fields(line), nil, &out, &diag); got != exitUsage || out.Len() != 0 || diag.Len() == 0 || strings.Contains(diag.String(), "private") {
			t.Errorf("command %q status=%d stdout=%q stderr=%q", line, got, &out, &diag)
		}
	}
}

func TestCLIStreamsAndLimits(t *testing.T) {
	t.Parallel()
	var out, diag bytes.Buffer
	if got := run(t.Context(), []string{"node", "locate", "--help"}, nil, &out, &diag); got != 0 || diag.Len() != 0 || !strings.Contains(out.String(), "--help") && !strings.Contains(out.String(), "Usage") {
		t.Fatal(got, &out, &diag)
	}
	out.Reset()
	if got := run(t.Context(), []string{"port", "observe", "--port", "eth1"}, nil, &out, &diag); got != 0 || !strings.Contains(out.String(), "IFINDEX") || !strings.Contains(out.String(), "eth1") {
		t.Fatal(got, &out, &diag)
	}
	data, err := os.ReadFile("testdata/alias.json")
	if err != nil {
		t.Fatal(err)
	}
	if got := run(t.Context(), []string{"plan", "review", "--file", "-"}, bytes.NewReader(data), io.Discard, &diag); got != 0 {
		t.Fatal(got, &diag)
	}
	big := io.MultiReader(strings.NewReader(strings.Repeat(" ", maxPlanBytes)), bytes.NewReader(data))
	if got := run(t.Context(), []string{"plan", "review", "--file", "-"}, big, io.Discard, &diag); got != exitFailure {
		t.Fatal(got)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if got := run(ctx, []string{"mac", "list"}, nil, io.Discard, io.Discard); got != exitCanceled {
		t.Fatal(got)
	}
}

func TestCLITableEscapesTerminalControls(t *testing.T) {
	t.Parallel()
	var out bytes.Buffer
	page := snmp.ResultPage{Rows: []snmp.ResultRow{{Name: "eth\n1", Summary: "\x1b[31m\tremapped"}}}
	if err := table(&out, page); err != nil || strings.ContainsAny(out.String(), "\t\x1b") || strings.Count(out.String(), "\n") != 3 {
		t.Fatal(err, fmt.Sprintf("%q", out.String()))
	}
}

func TestCLIShowsEndpointEvidenceAndBarriers(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ mac, want string }{
		{"00:11:22:33:44:55", "lldp_station"},
		{"00:11:22:33:44:77", "no_observation"},
	} {
		var out, diag bytes.Buffer
		if code := run(t.Context(), []string{"node", "locate", "--mac", tc.mac}, nil, &out, &diag); code != 0 || !strings.Contains(out.String(), "EVIDENCE") || !strings.Contains(out.String(), "BARRIERS") || !strings.Contains(out.String(), tc.want) {
			t.Fatal(code, &out, &diag)
		}
	}
}

func TestCLICompletionAndDiagnostics(t *testing.T) {
	t.Parallel()
	for _, format := range []string{"table", "json"} {
		for status, want := range map[string]int{"complete": 0, "partial": exitPartial, "unsupported": exitFailure, "unverified": exitFailure} {
			var out, diag bytes.Buffer
			page := snmp.ResultPage{Completion: status, Issues: []string{"scope_partial"}}
			got, err := writePage(&out, &diag, page, format)
			if got != want || err != nil || out.Len() == 0 {
				t.Fatal(got, err)
			}
			if format == "table" && !strings.Contains(diag.String(), "scope_partial") || format == "json" && (diag.Len() != 0 || !json.Valid(out.Bytes())) {
				t.Fatal(format, &out, &diag)
			}
		}
	}
}
