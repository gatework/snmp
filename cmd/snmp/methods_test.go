package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/gatework/snmp"
)

func TestMethodCLI(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ command, want string }{
		{"mib inspect IF-MIB::ifTable --limit 1", "IF-MIB::ifAdminStatus"},
		{"mib inspect IF-MIB::ifName", "INDEX(IF-MIB::ifIndex)"},
		{"mib inspect --symbol Q-BRIDGE-MIB::dot1qTpFdbPort", "dot1qFdbId"},
		{"method list --limit 100", "ports.name"},
		{"method describe ports.name", "ifIndex"},
		{"method check --name IF-MIB::ifName", "observed=true rows=2"},
		{"method read IF-MIB::ifName --index 2", "eth2"},
		{"method read --name ports.name --index 1", "eth1"},
		{"method read SNMPv2-MIB::sysName", "edge-01"},
		{"method read 1.3.6.1.2.1.1.5.0", "edge-01"},
		{"method read Q-BRIDGE-MIB::dot1qTpFdbPort --prefix 7", "7.0.17.34.51.68.85"},
	} {
		t.Run(tc.command, func(t *testing.T) {
			t.Parallel()
			var out, diag bytes.Buffer
			code := run(t.Context(), strings.Fields(tc.command), nil, &out, &diag)
			if code != 0 || diag.Len() != 0 || !strings.Contains(out.String(), tc.want) {
				t.Fatal(code, &out, &diag)
			}
		})
	}
}

func TestMethodCLIRejectsInvalidSelectors(t *testing.T) {
	t.Parallel()
	for _, cmd := range []string{
		"mib inspect ifName", "method describe", "method read", "method read ports.name --index 02",
		"method read ports.name --index 1 --prefix 1", "method check ports.name --index 1",
		"method read ports.name --index 1.2", "method read ports.name --prefix 1",
		"method read set_ifAlias", "method read 1.3.6.1.2.1.1.5.1",
	} {
		var out, diag bytes.Buffer
		if code := run(t.Context(), strings.Fields(cmd), nil, &out, &diag); code == 0 || !strings.Contains(diag.String(), "snmp:") {
			t.Errorf("%s status=%d stdout=%s stderr=%s", cmd, code, &out, &diag)
		}
	}
}

func TestMethodToolAllowlist(t *testing.T) {
	t.Parallel()
	responses := exchange(t, handshake+`{"jsonrpc":"2.0","method":"tools/call","id":2,"params":{"name":"method.list","arguments":{}}}
{"jsonrpc":"2.0","method":"tools/call","id":3,"params":{"name":"method.read","arguments":{"name":"ports.name","index":"2"}}}
{"jsonrpc":"2.0","method":"tools/call","id":4,"params":{"name":"method.read","arguments":{"name":"Q-BRIDGE-MIB::dot1qTpFdbPort","prefix":"7"}}}
{"jsonrpc":"2.0","method":"tools/call","id":5,"params":{"name":"method.describe","arguments":{"name":"SNMPv2-MIB::sysName"}}}
{"jsonrpc":"2.0","method":"tools/call","id":6,"params":{"name":"mib.inspect","arguments":{"symbol":"IF-MIB::ifName"}}}
{"jsonrpc":"2.0","method":"tools/call","id":7,"params":{"name":"method.check","arguments":{"name":"IF-MIB::ifName"}}}
`)
	if len(responses) != 7 {
		t.Fatal(responses)
	}
	for _, resp := range responses[1:] {
		var result toolResult
		if err := json.Unmarshal(resp.Result, &result); err != nil || resp.Error != nil || result.Structured == nil || result.IsError {
			t.Fatal(resp.Error, err, string(resp.Result))
		}
		page := result.Structured
		if page.Completion != "complete" || len(page.Rows) == 0 {
			t.Fatal(page)
		}
		switch page.Operation {
		case "method.list":
			var names []string
			for _, row := range page.Rows {
				names = append(names, row.Name)
			}
			if !slices.Equal(names, []string{"IF-MIB::ifName", "Q-BRIDGE-MIB::dot1qTpFdbPort", "SNMPv2-MIB::sysName", "ports.name"}) {
				t.Fatal(names)
			}
		case "method.read":
			v := page.Rows[0]
			if len(page.Rows) != 1 || v.Source == "" || v.State != "present" || v.Index == "2" && v.Summary != "eth2" || v.Index != "2" && (v.Index != "7.0.17.34.51.68.85" || v.Summary != "9") {
				t.Fatal(page)
			}
		}
	}
}

func TestMethodReadPageBoundToSelection(t *testing.T) {
	t.Parallel()
	svc, err := newDemo(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer svc.close()
	args := arguments{Name: "ports.name", Limit: 1}
	first, err := svc.call(t.Context(), "method.read", args)
	if err != nil || len(first.Rows) != 1 || first.Next == "" || first.Rows[0].Index != "1" {
		t.Fatal(first, err)
	}
	args.Cursor = first.Next
	next, err := svc.call(t.Context(), "method.read", args)
	if err != nil || len(next.Rows) != 1 || next.Next != "" || next.Rows[0].Index != "2" {
		t.Fatal(next, err)
	}
	args.Name = "IF-MIB::ifName"
	if _, err = svc.call(t.Context(), "method.read", args); !errors.Is(err, snmp.ErrPage) {
		t.Fatal(err)
	}
}
