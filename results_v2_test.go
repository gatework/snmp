package snmp_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/gatework/snmp"
)

func TestEvidenceReportRetainsSizeAndOwnership(t *testing.T) {
	t.Parallel()
	current := time.Unix(45, 0).UTC()
	row := snmp.ResultRowV2{
		Kind: "value", SourceIndex: "2.1", Attempts: []snmp.ResultAttempt{{Algorithm: strings.Repeat("x", 40000)}},
		Inputs:  []snmp.ResultInput{{Symbol: "IF-MIB::ifName"}},
		Counter: &snmp.CounterEvidence{StartedAt: current, EndedAt: current, IdentityMatch: new(true), PerSecond: new(1.25), BitsPerSecond: new(10.0)},
	}
	report := snmp.EvidenceReport("method.read", "approved", current, snmp.Complete, []snmp.ResultRowV2{row, row})
	mutate := func(r snmp.ResultRowV2) {
		r.Attempts[0].Algorithm = ""
		r.Inputs[0].Symbol = ""
		*r.Counter.IdentityMatch = false
		*r.Counter.PerSecond = 0
		*r.Counter.BitsPerSecond = 0
	}
	mutate(row)
	req := snmp.PageRequest{Device: "demo", Snapshot: "demo"}
	for i := range 3 {
		page, err := report.PageV2(req)
		raw, e := json.Marshal(page)
		if err != nil || e != nil || len(raw) > 65536 || page.Version != 2 || len(page.Rows) != 1 || (page.Next == "") != (i == 2) {
			t.Fatal(err, e, len(raw), page.Next)
		}
		r := page.Rows[0]
		if len(r.Attempts[0].Algorithm) != 40000 || r.Inputs[0].Symbol == "" || !*r.Counter.IdentityMatch || *r.Counter.PerSecond != 1.25 || *r.Counter.BitsPerSecond != 10 {
			t.Fatal("mutation reached a frozen page")
		}
		mutate(r)
		if i == 1 {
			req.Cursor = page.Next
			if _, err := report.Page(req); !errors.Is(err, snmp.ErrPage) {
				t.Fatal("accepted a v2 cursor on v1", err)
			}
		}
	}
}

func TestResultSchemaV2Fields(t *testing.T) {
	t.Parallel()
	type def struct {
		AdditionalProperties *bool
		Properties           map[string]json.RawMessage
	}
	check := func(raw json.RawMessage, typ reflect.Type) map[string]json.RawMessage {
		t.Helper()
		var schema def
		if err := json.Unmarshal(raw, &schema); err != nil || schema.AdditionalProperties == nil || *schema.AdditionalProperties {
			t.Fatal(typ, err)
		}
		keys := map[string]bool{}
		for _, f := range reflect.VisibleFields(typ) {
			if f.Anonymous {
				continue
			}
			name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
			if _, ok := schema.Properties[name]; !ok {
				t.Fatal(typ, name)
			}
			keys[name] = true
		}
		if len(schema.Properties) != len(keys) {
			t.Fatal(typ, len(keys), len(schema.Properties))
		}
		return schema.Properties
	}
	items := func(raw json.RawMessage) json.RawMessage {
		t.Helper()
		var v struct{ Items json.RawMessage }
		if err := json.Unmarshal(raw, &v); err != nil {
			t.Fatal(err)
		}
		return v.Items
	}
	page := check(snmp.ResultSchemaV2(), reflect.TypeFor[snmp.ResultPageV2]())
	row := check(items(page["rows"]), reflect.TypeFor[snmp.ResultRowV2]())
	check(row["counter"], reflect.TypeFor[snmp.CounterEvidence]())
	var guard struct {
		Defs map[string]json.RawMessage `json:"$defs"`
	}
	if err := json.Unmarshal(snmp.ResultSchemaV2(), &guard); err != nil {
		t.Fatal(err)
	}
	check(guard.Defs["guard"], reflect.TypeFor[snmp.CounterGuard]())
	check(items(row["attempts"]), reflect.TypeFor[snmp.ResultAttempt]())
	check(items(row["inputs"]), reflect.TypeFor[snmp.ResultInput]())
}

func TestMethodProjectionRedactsAndDetaches(t *testing.T) {
	t.Parallel()
	m := snmp.MethodResult{
		Stage:    snmp.MethodReading,
		Err:      fmt.Errorf("canary: %w", errors.Join(snmp.ErrIncomplete, snmp.ErrRequestTimeout)),
		Attempts: []snmp.MethodAttempt{{Err: errors.Join(snmp.ErrIncomplete, snmp.ErrProtocolRejected)}},
		Sample: snmp.Sample[[]snmp.MethodRow]{Completion: snmp.Partial, Data: []snmp.MethodRow{{
			Index: "1", SourceIndex: "3.5", Value: snmp.Field[snmp.Value]{State: snmp.Present, Value: snmp.Value{Kind: snmp.Octets, Bytes: []byte("canary")}},
		}}},
	}
	rows := m.Project(func(v snmp.Value) string { v.Bytes[0] = 'C'; return "hidden" })
	raw, err := json.Marshal(rows)
	if err != nil || strings.Contains(string(raw), "canary") || m.Status() != snmp.DevicePartial || string(m.Sample.Data[0].Value.Value.Bytes) != "canary" {
		t.Fatal(err, string(raw))
	}
	r := rows[0]
	if r.SourceIndex != "3.5" || !r.Derived || r.Attempts[0].Issue != "protocol_rejected" || r.Issue != "request_timeout" {
		t.Fatal(r)
	}
	m.Sample.Data = nil
	if m.Status() != snmp.DeviceFailed || m.Project(nil)[0].State != "unknown" {
		t.Fatal(m.Status())
	}
}

func TestRateReportUnpairedInterfaces(t *testing.T) {
	t.Parallel()
	sample := func(id snmp.IfIndex, at int64, ticks uint64) snmp.CounterSnapshot {
		c := openClient(t, counterReplay(t, 2, time.Unix(at, 0), ticks, 0, 0), snmp.WithDeviceID("west"))
		result, err := c.Device().Ports().SampleCounters(t.Context(), snmp.CounterQuery{Interfaces: []snmp.IfIndex{id}})
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	report, err := snmp.RateReport(sample(1, 100, 1000), sample(2, 110, 2000), nil)
	if err != nil {
		t.Fatal(err)
	}
	page, err := report.PageV2(snmp.PageRequest{Device: "west", Snapshot: "west-01", Limit: 100})
	if err != nil || len(page.Rows) != 26 {
		t.Fatal(err, len(page.Rows))
	}
	for _, r := range page.Rows {
		c := r.Counter
		if c.Reason != string(snmp.CounterPortMissing) || c.PerSecond != nil || c.Delta != "" || c.IdentityMatch != nil || r.State != "unknown" {
			t.Fatal(r, *c)
		}
		if r.IfIndex == 1 {
			if c.Value != "" || r.SourceIndex != "" || r.Source != "" || c.Width != 0 || c.Guard.Identity != "missing" || c.PreviousValue != "0" || c.PreviousSource == "" {
				t.Fatal(r, *c)
			}
		} else if c.PreviousValue != "" || c.PreviousWidth != 0 || c.PreviousSource != "" || c.PreviousGuard.Identity != "missing" || c.Value != "0" || r.SourceIndex != "2" {
			t.Fatal(r, *c)
		}
	}
	raw, err := json.Marshal(page)
	if err != nil || strings.Contains(string(raw), "eth1") || strings.Contains(string(raw), "eth2") {
		t.Fatal("identity disclosed", err)
	}
}

func TestReportLLDPAgentIdentity(t *testing.T) {
	t.Parallel()
	for _, known := range []bool{false, true} {
		reader := endpointReader()
		if !known {
			delete(reader.tables, destMAC)
		}
		snapshot, err := openClient(t, reader).Device().Collect(t.Context(), snmp.CollectionQuery{Endpoints: &snmp.EndpointQuery{}})
		if err != nil {
			t.Fatal(err)
		}
		mac := [6]byte{0, 1, 2, 3, 0, 1}
		for _, report := range []snmp.Report{snapshot.PortReport(1, false), snapshot.LocateMACReport(mac)} {
			page, err := report.PageV2(snmp.PageRequest{Device: "edge", Snapshot: "approved"})
			if err != nil {
				t.Fatal(err)
			}
			seen := false
			for _, row := range page.Rows {
				if row.Kind != "neighbor" {
					continue
				}
				seen = true
				if row.LLDPv2Agent == nil || *row.LLDPv2Agent != 1 || (row.NearestBridge != nil) != known || known && !*row.NearestBridge {
					t.Fatal(row)
				}
			}
			if !seen {
				t.Fatal(page.Operation)
			}
		}
	}
}

func TestReportPartialLearningFromComposite(t *testing.T) {
	t.Parallel()
	reader := endpointReader()
	reader.partial = "1.3.6.1.2.1.17.7.1.2.2.1.2"
	snapshot, err := openClient(t, reader).Device().Collect(t.Context(), snmp.CollectionQuery{Endpoints: &snmp.EndpointQuery{}})
	if !errors.Is(err, snmp.ErrIncomplete) {
		t.Fatal(err)
	}
	page, err := snapshot.MACReport().PageV2(snmp.PageRequest{Device: "edge", Snapshot: "approved"})
	if err != nil || page.Completion != "partial" || len(page.Issues) != 1 || page.Issues[0] != "learning_partial" {
		t.Fatal(err, page.Completion, page.Issues)
	}
}
