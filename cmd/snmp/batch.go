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
	return collectVersion(ctx, query, 1)
}

func collectVersion(ctx context.Context, query snmp.CollectionQuery, version int) ([]batchRow, error) {
	ids := batchDevices()
	results := make([][]batchRow, len(ids))
	collector := snmp.BatchCollector{Dial: batchClient}
	_, err := collector.Collect(ctx, ids, query, func(ctx context.Context, result snmp.DeviceResult) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		rows, err := batchRows(result, query, version)
		if version != 2 {
			for i := range rows {
				rows[i].CatalogVersion = ""
				rows[i].RulesVersion = ""
				rows[i].Inputs = nil
			}
		}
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

	Device         string             `json:"device"`
	Platform       string             `json:"platform,omitempty"`
	Status         snmp.DeviceStatus  `json:"status"`
	Completion     string             `json:"completion"`
	Exact          snmp.Index         `json:"exact,omitempty"`
	Prefix         snmp.Index         `json:"prefix,omitempty"`
	SourceIndex    snmp.Index         `json:"source_index,omitempty"`
	Derived        bool               `json:"derived,omitempty"`
	Stage          snmp.MethodStage   `json:"stage,omitempty"`
	Issue          string             `json:"issue,omitempty"`
	Attempts       []batchAttempt     `json:"attempts,omitempty"`
	Inputs         []snmp.ResultInput `json:"inputs,omitempty"`
	CatalogVersion string             `json:"catalog_version,omitempty"`
	RulesVersion   string             `json:"rules_version,omitempty"`
}

func (r batchRow) clone() batchRow {
	if r.Zone != nil {
		r.Zone = new(*r.Zone)
	}
	r.VLANs = slices.Clone(r.VLANs)
	r.Evidence = slices.Clone(r.Evidence)
	r.Barriers = slices.Clone(r.Barriers)
	r.Attempts = slices.Clone(r.Attempts)
	r.Inputs = slices.Clone(r.Inputs)
	return r
}

type batchAttempt = snmp.ResultAttempt

func batchRows(result snmp.DeviceResult, q snmp.CollectionQuery, version int) ([]batchRow, error) {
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
	return domainBatchRows(report, base, version)
}

// Project from the requested representation before applying the outer batch
// budget. Native rows have the same source keys as the single-device report.
func domainBatchRows(report snmp.Report, base batchRow, version int) ([]batchRow, error) {
	req := snmp.PageRequest{Device: base.Device, Snapshot: "offline-recording", Limit: 100}
	var rows []batchRow
	for {
		var issues []string
		if version == 2 {
			page, err := report.PageV2(req)
			if err != nil {
				return nil, err
			}
			req.Cursor, base.Completion, issues = page.Next, page.Completion, page.Issues
			for _, cell := range page.Rows {
				row := base
				row.ResultRow, row.SourceIndex = cell.ResultRow, cell.SourceIndex
				rows = append(rows, row)
			}
		} else {
			page, err := report.Page(req)
			if err != nil {
				return nil, err
			}
			req.Cursor, base.Completion, issues = page.Next, page.Completion, page.Issues
			for _, cell := range page.Rows {
				row := base
				row.ResultRow = cell
				rows = append(rows, row)
			}
		}
		if slices.Contains(issues, "row_too_large") {
			rows = append(rows, oversizeCoverage(base))
		}
		if req.Cursor == "" {
			break
		}
	}
	if len(rows) == 0 {
		rows = append(rows, base)
	}
	return rows, nil
}

func methodBatchRows(base batchRow, m snmp.MethodResult) []batchRow {
	projected := m.Project(valueText)
	rows := make([]batchRow, len(projected))
	for i, v := range projected {
		rows[i] = base
		rows[i].ResultRow = v.ResultRow
		rows[i].Exact, rows[i].Prefix = v.Exact, v.Prefix
		rows[i].Status, rows[i].Completion = v.Status, v.Completion
		rows[i].SourceIndex, rows[i].Derived = v.SourceIndex, v.Derived
		rows[i].Stage, rows[i].Issue, rows[i].Attempts = v.Stage, v.Issue, v.Attempts
		rows[i].Inputs = v.Inputs
		rows[i].CatalogVersion, rows[i].RulesVersion = v.CatalogVersion, v.RulesVersion
	}
	return rows
}

func batchIssue(err error) string { return snmp.IssueCode(err) }
