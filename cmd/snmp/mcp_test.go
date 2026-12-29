package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/gatework/snmp"
)

const handshake = `{"jsonrpc":"2.0","method":"initialize","id":"a","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"offline-test","version":"1"}}}
{"jsonrpc":"2.0","method":"notifications/initialized"}
`

type reply struct {
	ID     json.RawMessage `json:"id"`
	Result json.RawMessage `json:"result"`
	Error  *rpcError       `json:"error"`
}

func exchange(t *testing.T, requests string) []reply {
	t.Helper()
	var out, diag bytes.Buffer
	if code := run(t.Context(), []string{"mcp"}, strings.NewReader(requests), &out, &diag); code != 0 || diag.Len() != 0 {
		t.Fatalf("MCP status=%d stderr=%s", code, &diag)
	}
	var results []reply
	lines := bufio.NewScanner(&out)
	lines.Buffer(make([]byte, 4096), 1<<20)
	for lines.Scan() {
		if bytes.Contains(lines.Bytes(), []byte("secret-canary")) {
			t.Fatal("leaked supplied text")
		}
		var r reply
		if err := json.Unmarshal(lines.Bytes(), &r); err != nil {
			t.Fatalf("MCP framing: %v", err)
		}
		results = append(results, r)
	}
	if err := lines.Err(); err != nil {
		t.Fatal(err)
	}
	return results
}

func TestMCPReadOnlyCatalog(t *testing.T) {
	t.Parallel()
	responses := exchange(t, handshake+`{"jsonrpc":"2.0","method":"tools/list","id":2}
{"jsonrpc":"2.0","method":"ping","id":3}
`)
	if len(responses) != 3 || string(responses[0].ID) != `"a"` || !bytes.Contains(responses[0].Result, []byte(`"protocolVersion":"2025-11-25"`)) || string(responses[2].Result) != "{}" {
		t.Fatal(responses)
	}
	var catalog struct {
		Tools []tool `json:"tools"`
	}
	if err := json.Unmarshal(responses[1].Result, &catalog); err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, op := range catalog.Tools {
		names = append(names, op.Name)
		if !json.Valid(op.Output) || op.Input["additionalProperties"] != false || !op.Annotations["readOnlyHint"] || op.Annotations["destructiveHint"] || op.Annotations["openWorldHint"] {
			t.Fatal(op)
		}
	}
	slices.Sort(names)
	expected := []string{"batch.results", "batch.summary", "binding.list", "change.preview", "device.collect", "device.inventory", "mac.list", "method.check", "method.describe", "method.list", "method.read", "mib.inspect", "node.locate", "plan.review", "port.counters", "port.issues", "port.observe", "port.rates"}
	if !slices.Equal(names, expected) {
		t.Fatal(names)
	}
}

func TestMCPCallAndReview(t *testing.T) {
	t.Parallel()
	plan, err := os.ReadFile("testdata/alias.json")
	if err != nil {
		t.Fatal(err)
	}
	var compact bytes.Buffer
	if err = json.Compact(&compact, plan); err != nil {
		t.Fatal(err)
	}
	responses := exchange(t, handshake+fmt.Sprintf(`{"jsonrpc":"2.0","method":"tools/call","id":2,"params":{"name":"node.locate","arguments":{"ip":"192.0.2.10","limit":1}}}
{"jsonrpc":"2.0","method":"tools/call","id":3,"params":{"name":"plan.review","arguments":{"plan":%s}}}
{"jsonrpc":"2.0","method":"tools/call","id":4,"params":{"name":"change.preview","arguments":{"if_index":1,"alias":"desk-1"}}}
`, &compact))
	if len(responses) != 4 {
		t.Fatal(responses)
	}
	for i, name := range []string{"node.locate", "plan.review", "change.preview"} {
		response := responses[i+1]
		var result toolResult
		if err := json.Unmarshal(response.Result, &result); err != nil || response.Error != nil || result.IsError || result.Structured == nil || result.Structured.Operation != name || len(result.Content) != 1 {
			t.Fatalf("%s: %v %v %s", name, err, response.Error, response.Result)
		}
		var page snmp.ResultPage
		if err := json.Unmarshal([]byte(result.Content[0].Text), &page); err != nil || page.Operation != name || page.Snapshot != result.Structured.Snapshot || i == 0 && len(page.Rows) != 1 {
			t.Fatal(err, page)
		}
	}
}

func TestMCPDeniesUnsupportedArguments(t *testing.T) {
	t.Parallel()
	params := []string{
		`{"name":"method.read","arguments":{"name":"IF-MIB::ifAlias"}}`,
		`{"name":"method.check","arguments":{"name":"SNMPv2-MIB::sysDescr"}}`,
		`{"name":"method.describe","arguments":{"name":"1.3.6.1.2.1.1.5.0"}}`,
		`{"name":"method.read","arguments":{"name":"secret-canary"}}`,
		`{"name":"method.read","arguments":{"name":"IF-MIB::ifName","tool":false}}`,
		`{"name":"method.read","arguments":{"name":"IF-MIB::ifName","index":"2","prefix":"1"}}`,
		`{"name":"method.read","arguments":{"name":"IF-MIB::ifName","index":"02"}}`,
		`{"name":"method.read","arguments":{"name":"IF-MIB::ifName","index":1}}`,
		`{"name":"method.list","arguments":{"device":"edge-01","module":"secret-canary"}}`,
		`{"name":"mib.inspect","arguments":{"symbol":"SNMPv2-MIB::sysDescr"}}`,
		`{"name":"mib.inspect","arguments":{"symbol":"ports.name"}}`,
		`{"name":"plan.review","arguments":{"file":"secret-canary"}}`,
		`{"name":"plan.review","arguments":{"plan":"secret-canary"}}`,
		`{"name":"device.inventory","arguments":{"community":"secret-canary"}}`,
		`{"name":"binding.list","arguments":{"limit":1000}}`,
		`{"name":"mac.list","arguments":{"limit":1,"limit":2}}`,
		`{"name":"mac.list","arguments":{"Limit":1}}`,
		`{"name":"mac.list","arguments":{"limit":null}}`,
		`{"name":"node.locate","arguments":{"mac":"00:11:22:33:44:55","ip":"192.0.2.10"}}`,
		`{"name":"change.preview","arguments":{"if_index":1,"alias":"desk-1","approved":true}}`,
		`{"name":"change.execute"}`,
		`{"name":"plan.approve"}`,
	}
	var requests strings.Builder
	requests.WriteString(handshake)
	for i, p := range params {
		fmt.Fprintf(&requests, "{\"jsonrpc\":\"2.0\",\"method\":\"tools/call\",\"id\":%d,\"params\":%s}\n", i, p)
	}
	responses := exchange(t, requests.String())
	if len(responses) != len(params)+1 {
		t.Fatal(responses)
	}
	for i, r := range responses[1:] {
		if r.Error == nil || r.Error.Code != -32602 {
			t.Errorf("%s: %v %s", params[i], r.Error, r.Result)
		}
	}
}

func TestMCPMalformedRequestDoesNotBreakFraming(t *testing.T) {
	t.Parallel()
	responses := exchange(t, `{
{"jsonrpc":"1.0","method":"ping","id":1}
{"jsonrpc":"2.0","method":"tools/list","id":2}
{"jsonrpc":"2.0","method":"change.execute","id":3}
`)
	want := []int{-32700, -32600, -32002, -32601}
	if len(responses) != len(want) {
		t.Fatal(responses)
	}
	for i, r := range responses {
		if r.Error == nil || r.Error.Code != want[i] {
			t.Fatal(i, r)
		}
	}
}

func TestMCPPlanTextPreservesKeyOrder(t *testing.T) {
	t.Parallel()
	data, err := json.Marshal(string(examplePlan))
	if err != nil {
		t.Fatal(err)
	}
	responses := exchange(t, handshake+fmt.Sprintf(`{"jsonrpc":"2.0","method":"tools/call","id":1,"params":{"name":"plan.review","arguments":{"plan":%s}}}
`, data))
	if len(responses) != 2 || responses[1].Error != nil || !bytes.Contains(responses[1].Result, []byte(`"operation":"plan.review"`)) {
		t.Fatal(responses)
	}
}

func TestMCPRefreshInvalidatesOldPages(t *testing.T) {
	t.Parallel()
	service, err := newDemo(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := service.close(); err != nil {
			t.Error(err)
		}
	})
	server := mcpServer{service: service, negotiated: true, ready: true}
	call := func(name string, args map[string]any) toolResult {
		t.Helper()
		raw, e := json.Marshal(map[string]any{"name": name, "arguments": args})
		if e != nil {
			t.Fatal(e)
		}
		r := server.call(t.Context(), json.RawMessage("7"), raw)
		result, ok := r.Result.(toolResult)
		if !ok {
			t.Fatal(r.Error)
		}
		return result
	}
	a := map[string]any{"ip": "192.0.2.10", "limit": 1}
	page := call("node.locate", a).Structured
	if page == nil || page.Next == "" {
		t.Fatal(page)
	}
	a["cursor"] = page.Next
	next := call("node.locate", a).Structured
	if next == nil || page.Snapshot != next.Snapshot || len(next.Rows) != 1 || page.Rows[0].Kind == next.Rows[0].Kind {
		t.Fatal(page, next)
	}
	if !call("device.collect", map[string]any{"device": "secret-canary"}).IsError {
		t.Fatal("unauthorized device")
	}
	if call("node.locate", a).IsError {
		t.Fatal("denied request changed the current snapshot")
	}
	fresh := call("device.collect", map[string]any{}).Structured
	if fresh == nil || fresh.Snapshot == page.Snapshot || !call("node.locate", a).IsError {
		t.Fatal("old cursor survived refresh")
	}
}
