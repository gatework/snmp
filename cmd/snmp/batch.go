package main

import (
	"context"
	"errors"
	"slices"
	"strings"

	"github.com/gatework/snmp"
)

// The CLI can execute a fixed inventory. The MCP server can only filter an
// already published, redacted projection of a separate frozen recording.
func cliOperations() []operation {
	page := []string{"limit", "cursor"}
	return append(operations(),
		operation{name: "batch.inventory", description: "List inventory for three offline switches.", fields: page},
		operation{name: "batch.learning", description: "List learned MAC addresses across the offline switches.", fields: page},
		operation{name: "batch.bindings", description: "List ARP and ND observations across the offline switches.", fields: page},
		operation{name: "batch.read", description: "Query a business name, MIB object or OID on three offline switches.", fields: slices.Concat(page, []string{"name", "index", "prefix"}), required: []string{"name"}},
	)
}

func batchDevices() []string { return []string{"switch-01", "switch-02", defaultDevice} }

func (cmd *command) batchQuery() snmp.CollectionQuery {
	switch cmd.name {
	case "batch.inventory":
		return snmp.CollectionQuery{Inventory: &snmp.InventoryQuery{}}
	case "batch.learning":
		return snmp.CollectionQuery{Learning: &snmp.LearningQuery{}}
	case "batch.bindings":
		return snmp.CollectionQuery{Bindings: &snmp.BindingQuery{}}
	default:
		return snmp.CollectionQuery{Methods: []snmp.MethodQuery{{Name: cmd.args.Name, Exact: cmd.args.Index, Prefix: cmd.args.Prefix}}}
	}
}

// Only retain the projected rows needed to order this small, fixed fixture.
// A host can stream large observations to its own store in the callback.
func collectDemo(ctx context.Context, query snmp.CollectionQuery) ([]batchRow, error) {
	ids := batchDevices()
	results := make([][]batchRow, len(ids))
	collector := snmp.BatchCollector{Dial: batchClient}
	_, err := collector.Collect(ctx, ids, query, func(ctx context.Context, result snmp.DeviceResult) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		rows, err := batchRows(result, query)
		results[result.Index] = rows
		return err
	})
	if err != nil {
		return nil, err
	}
	return slices.Concat(results...), nil
}

type batchRow struct {
	snmp.ResultRow

	Device      string            `json:"device"`
	Platform    string            `json:"platform,omitempty"`
	Status      snmp.DeviceStatus `json:"status"`
	Completion  string            `json:"completion"`
	Exact       snmp.Index        `json:"exact,omitempty"`
	Prefix      snmp.Index        `json:"prefix,omitempty"`
	SourceIndex snmp.Index        `json:"source_index,omitempty"`
	Derived     bool              `json:"derived,omitempty"`
	Stage       snmp.MethodStage  `json:"stage,omitempty"`
	Issue       string            `json:"issue,omitempty"`
	Attempts    []batchAttempt    `json:"attempts,omitempty"`
}

type batchAttempt struct {
	Symbol         snmp.Symbol `json:"symbol,omitempty"`
	Algorithm      string      `json:"algorithm,omitempty"`
	Exact          snmp.Index  `json:"exact,omitempty"`
	Prefix         snmp.Index  `json:"prefix,omitempty"`
	Completion     string      `json:"completion"`
	Rows           int         `json:"rows"`
	Fallback       string      `json:"fallback,omitempty"`
	NoSuchInstance bool        `json:"no_such_instance,omitempty"`
	Issue          string      `json:"issue,omitempty"`
}

func batchRows(result snmp.DeviceResult, q snmp.CollectionQuery) ([]batchRow, error) {
	base := batchRow{
		Device: result.DeviceID, Status: result.Status, Completion: "unverified",
		Kind: "coverage", State: "unknown",
	}
	base.Platform = strings.TrimSpace(result.Platform.Vendor + " " + result.Platform.Model.Value)
	if base.Platform == "" && result.Platform.Driver != "standard" {
		base.Platform = result.Platform.Driver
	}
	snap := result.Snapshot
	if snap == nil {
		base.Issue = batchIssue(result.Err)
		if len(q.Methods) == 0 {
			return []batchRow{base}, nil
		}
		rows := make([]batchRow, len(q.Methods))
		for i, m := range q.Methods {
			rows[i] = base
			rows[i].Name, rows[i].Exact, rows[i].Prefix = m.Name, m.Exact, m.Prefix
		}
		return rows, nil
	}
	if len(q.Methods) > 0 {
		var rows []batchRow
		for m := range snap.MethodResults() {
			rows = append(rows, methodBatchRows(base, m)...)
		}
		return rows, nil
	}
	var report snmp.Report
	switch {
	case q.Inventory != nil:
		report = snap.InventoryReport()
	case q.Learning != nil:
		report = snap.MACReport()
	case q.Bindings != nil:
		report = snap.BindingReport()
	default:
		return nil, errors.New("unknown offline batch query")
	}
	base.Issue = batchIssue(result.Err)
	req := snmp.PageRequest{Device: result.DeviceID, Snapshot: "offline-recording", Limit: 100}
	var rows []batchRow
	for {
		page, err := report.Page(req)
		if err != nil {
			return nil, err
		}
		base.Completion = page.Completion
		for _, cell := range page.Rows {
			base.ResultRow = cell
			rows = append(rows, base)
		}
		if page.Next == "" {
			break
		}
		req.Cursor = page.Next
	}
	if len(rows) == 0 {
		rows = append(rows, base)
	}
	return rows, nil
}

func methodBatchRows(base batchRow, m snmp.MethodResult) []batchRow {
	base.Name, base.Exact, base.Prefix = m.Query.Name, m.Query.Exact, m.Query.Prefix
	base.Completion, base.Stage, base.Issue = coverageText(m.Sample.Completion), m.Stage, batchIssue(m.Err)
	// A sibling query may be incomplete. Filtering must preserve this
	// particular observation's outcome independently of its siblings.
	switch {
	case errors.Is(m.Err, context.Canceled):
		base.Status = snmp.DeviceCanceled
	case m.Conclusive():
		base.Status = snmp.DeviceComplete
	case len(m.Sample.Data) > 0:
		base.Status = snmp.DevicePartial
	default:
		base.Status = snmp.DeviceFailed
	}
	for _, a := range m.Attempts {
		base.Attempts = append(base.Attempts, batchAttempt{
			Symbol: a.Symbol, Algorithm: a.Algorithm, Exact: a.Exact, Prefix: a.Prefix,
			Completion: coverageText(a.Completion), Rows: a.Rows, Issue: batchIssue(a.Err),
			Fallback: a.Fallback, NoSuchInstance: a.NoSuchInstance,
		})
	}
	if len(m.Sample.Data) == 0 {
		if base.Status == snmp.DeviceComplete && m.Sample.Completion == snmp.Complete {
			base.State = "empty"
		}
		return []batchRow{base}
	}
	rows := make([]batchRow, len(m.Sample.Data))
	for i, cell := range m.Sample.Data {
		rows[i] = base
		rows[i].ResultRow = methodValueRow(m.Query.Name, cell)
		rows[i].SourceIndex = cell.SourceIndex
		rows[i].Derived = cell.Derived()
	}
	return rows
}

func coverageText(c snmp.Completion) string {
	switch c {
	case snmp.Complete:
		return "complete"
	case snmp.Unsupported:
		return "unsupported"
	case snmp.Partial:
		return "partial"
	case snmp.Unverified:
		return "unverified"
	}
	return "unknown"
}

// Expose stable categories, never raw reader, callback or transport errors.
func batchIssue(err error) string {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, context.Canceled):
		return "canceled"
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	case errors.Is(err, snmp.ErrBudgetExceeded):
		return "budget_exceeded"
	case errors.Is(err, snmp.ErrReadRestricted):
		return "restricted"
	case errors.Is(err, snmp.ErrCatalogConflict):
		return "ambiguous_definition"
	case errors.Is(err, snmp.ErrInvalidOID):
		return "invalid_oid"
	case errors.Is(err, snmp.ErrMalformed):
		return "malformed"
	case errors.Is(err, snmp.ErrOfflineMiss):
		return "offline_miss"
	case errors.Is(err, snmp.ErrIncomplete):
		return "incomplete"
	case errors.Is(err, snmp.ErrNoSuchObject):
		return "no_such_object"
	case errors.Is(err, snmp.ErrMissing):
		return "missing"
	case errors.Is(err, snmp.ErrUnsupported):
		return "unsupported"
	default:
		return "failed"
	}
}
