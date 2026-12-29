package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/gatework/snmp"
)

type batchPage struct {
	Version    int         `json:"version"`
	Operation  string      `json:"operation"`
	Snapshot   string      `json:"snapshot"`
	ObservedAt time.Time   `json:"observed_at"`
	Completion string      `json:"completion"`
	Counts     batchCounts `json:"counts"`
	Rows       []batchRow  `json:"rows"`
	Next       string      `json:"next,omitempty"`
}

type batchCounts struct {
	Devices    int  `json:"devices"`
	Complete   int  `json:"complete"`
	Partial    int  `json:"partial"`
	Failed     int  `json:"failed"`
	Canceled   int  `json:"canceled,omitempty"`
	WithValues *int `json:"with_values,omitempty"` // Only meaningful for method queries. Zero is evidence.
}

// Rows already follow inventory order. Preserve devices with no values.
func summarizeBatch(op string, rows []batchRow) ([]batchRow, batchCounts) {
	var summary []batchRow
	for _, r := range rows {
		if len(summary) == 0 || summary[len(summary)-1].Device != r.Device {
			summary = append(summary, batchRow{
				Device: r.Device, Platform: r.Platform, Status: r.Status, Completion: r.Completion,
				Kind: "device", State: "unknown",
			})
		}
		item := &summary[len(summary)-1]
		if item.Status == snmp.DeviceCanceled || r.Status == snmp.DeviceCanceled {
			item.Status = snmp.DeviceCanceled
		} else if item.Status != r.Status {
			item.Status = snmp.DevicePartial
		}
		if item.Completion != r.Completion {
			item.Completion = "partial"
		}
		if r.State == "present" {
			item.State = "present"
		}
	}
	counts := batchCounts{Devices: len(summary)}
	withValues := 0
	for i, r := range summary {
		if r.State == "present" {
			withValues++
		}
		switch r.Status {
		case snmp.DeviceComplete:
			counts.Complete++
		case snmp.DevicePartial:
			counts.Partial++
		case snmp.DeviceCanceled:
			counts.Canceled++
		case snmp.DeviceFailed, snmp.DeviceNotStarted:
			counts.Failed++
		}
		summary[i].Summary = string(r.Status)
	}
	if op == "batch.read" || op == "batch.results" || op == "batch.summary" {
		counts.WithValues = &withValues
	}
	return summary, counts
}

// Keep enough room for our fixed snapshot ID, device counts and cursor. A
// row that cannot fit must not strand the cursor or hide later devices.
const batchRowsBudget = (64 << 10) - 512

func oversizeCoverage(row batchRow) batchRow {
	status := row.Status
	if status == snmp.DeviceComplete {
		status = snmp.DevicePartial
	}
	out := batchRow{Device: row.Device, Status: status, Completion: "partial", Kind: "coverage", State: "unknown", Issue: "row_too_large"}
	if len(row.Name) <= 255 && (row.Kind == "value" || row.Kind == "coverage") {
		out.Name = row.Name
	}
	return out
}

// Count the projected results on every page, including the first page when
// a later device has an oversized value. Keep the recording immutable.
func boundedBatchRows(rows []batchRow) []batchRow {
	var bounded []batchRow
	for i, row := range rows {
		encoded, _ := json.Marshal(row) // makeBatchPage already validated the recording.
		if len(encoded)+1 <= batchRowsBudget {
			continue
		}
		if bounded == nil {
			bounded = slices.Clone(rows)
		}
		bounded[i] = oversizeCoverage(row)
	}
	if bounded == nil {
		return rows
	}
	return bounded
}

// A token binds the redacted recording, its authorization revision and
// selection. Authorization is checked separately on every tool call.
func makeBatchPage(op, revision string, rows []batchRow, args arguments) (batchPage, error) {
	identity, err := json.Marshal(rows)
	if err != nil {
		return batchPage{}, errors.New("invalid offline recording")
	}
	if len(identity) > batchRowsBudget {
		rows = boundedBatchRows(rows)
	}
	sum, counts := summarizeBatch(op, rows)
	page := batchPage{
		Version: 1, Operation: op, Snapshot: fmt.Sprintf("%s-%x", revision, sha256.Sum256(identity)),
		ObservedAt: demoReader{}.SnapshotTime(), Completion: "complete", Counts: counts,
	}
	if counts.Failed+counts.Canceled == counts.Devices {
		page.Completion = "failed"
	} else if counts.Complete < counts.Devices {
		page.Completion = "partial"
	}
	if op == "batch.summary" {
		rows = sum
	}
	filter, _ := json.Marshal([]string{op, page.Snapshot, args.Device, args.Name, string(args.Index), string(args.Prefix)})
	token := fmt.Sprintf("%x.", sha256.Sum256(filter))
	return page.slice(rows, token, args)
}

func (p batchPage) slice(rows []batchRow, token string, args arguments) (batchPage, error) {
	start := 0
	if args.Cursor != "" {
		raw, ok := strings.CutPrefix(args.Cursor, token)
		i, err := strconv.Atoi(raw)
		if !ok || err != nil || strconv.Itoa(i) != raw || i < 1 || i >= len(rows) {
			return batchPage{}, snmp.ErrPage
		}
		start = i
	}
	if args.Limit < 1 || args.Limit > 100 {
		return batchPage{}, snmp.ErrPage
	}
	head, _ := json.Marshal(p)
	room := (64 << 10) - len(head) - 120
	end := start
	for end < len(rows) && end-start < args.Limit {
		row, _ := json.Marshal(rows[end])
		if len(row)+1 > room {
			if end == start {
				return batchPage{}, errors.New("offline result exceeds page capacity")
			}
			break
		}
		room -= len(row) + 1
		end++
	}
	// Only detach the selected rows. A returned page must not retain mutable
	// slices from a frozen recording or affect the identity of its next page.
	p.Rows = make([]batchRow, end-start)
	for i, row := range rows[start:end] {
		p.Rows[i] = row.clone()
	}
	if end < len(rows) {
		p.Next = token + strconv.Itoa(end)
	}
	return p, nil
}

func (cmd *command) invokeBatch(ctx context.Context, out io.Writer) (int, error) {
	rows, err := collectVersion(ctx, cmd.batchQuery(), cmd.version)
	if err != nil {
		if errors.Is(err, snmp.ErrMalformed) {
			return exitUsage, errors.New("invalid batch query")
		}
		return exitFailure, errors.New("offline batch failed")
	}
	page, err := makeBatchPage(cmd.name, "demo-v"+strconv.Itoa(cmd.version), rows, cmd.args)
	page.Version = cmd.version
	if errors.Is(err, snmp.ErrPage) {
		return exitUsage, errors.New("invalid batch cursor for this query")
	}
	if err != nil {
		return exitFailure, err
	}
	if cmd.output == "json" {
		err = json.NewEncoder(out).Encode(page)
	} else {
		err = page.table(out)
	}
	if err != nil {
		return exitFailure, errors.New("cannot write output")
	}
	switch page.Completion {
	case "complete":
		return 0, nil
	case "partial":
		return exitPartial, nil
	default:
		return exitFailure, nil
	}
}

func (p batchPage) table(out io.Writer) error {
	var buf bytes.Buffer
	w := tabwriter.NewWriter(&buf, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "DEVICE\tPLATFORM\tNAME\tINDEX\tVALUE\tSTATE\tSOURCE\tSOURCE INDEX\tISSUE")
	for _, r := range p.Rows {
		name := r.Name
		if name == "" {
			name = r.Kind
		}
		value := r.Summary
		if r.Derived {
			value += " (derived)"
		}
		if r.MAC != "" || r.IP != "" {
			value = strings.TrimSpace(r.IP + " " + r.MAC)
		}
		if r.IfIndex != 0 {
			value += fmt.Sprintf(" (ifIndex %d)", r.IfIndex)
		}
		if len(r.VLANs) > 0 {
			value += " VLAN " + vlanText(r.VLANs)
		}
		fields := []string{r.Device, r.Platform, name, string(r.Index), value, r.State, string(r.Source), string(r.SourceIndex), r.Issue}
		for i, s := range fields {
			if s == "" {
				fields[i] = "-"
			} else {
				fields[i] = safeText(s)
			}
		}
		fmt.Fprintln(w, strings.Join(fields, "\t"))
	}
	if err := w.Flush(); err != nil {
		return err
	}
	n := p.Counts
	fmt.Fprintf(&buf, "\n%d devices  %d complete  %d partial  %d failed", n.Devices, n.Complete, n.Partial, n.Failed)
	if n.Canceled != 0 {
		fmt.Fprintf(&buf, "  %d canceled", n.Canceled)
	}
	if n.WithValues != nil {
		fmt.Fprintf(&buf, "  %d with values", *n.WithValues)
	}
	buf.WriteByte('\n')
	if p.Next != "" {
		fmt.Fprintf(&buf, "Next page: --cursor %s\n", p.Next)
	}
	_, err := buf.WriteTo(out)
	return err
}
