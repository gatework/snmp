package main

import (
	_ "embed"
	"encoding/json"
	"errors"
	"slices"
)

var (
	//go:embed batch-page.schema.json
	batchSchema json.RawMessage
	//go:embed testdata/batch.json
	batchRecording []byte
)

func toolOperations() []operation {
	return append(operations(),
		operation{name: "batch.summary", description: "Summarize the authorized frozen batch, optionally for one device.", fields: []string{"device", "limit", "cursor"}},
		operation{name: "batch.results", description: "Retrieve recorded values, source attempts and issues by device or method. Never collects data.", fields: []string{"device", "name", "limit", "cursor"}},
	)
}

func (op operation) batchTool() bool { return op.name == "batch.results" || op.name == "batch.summary" }

func batchNames() []string { return []string{"ports.duplex", "IF-MIB::ifName", "IF-MIB::ifInErrors"} }

type frozenBatch struct {
	revision string
	rows     []batchRow
}

func loadBatch() (frozenBatch, error) {
	var rows []batchRow
	if err := json.Unmarshal(batchRecording, &rows); err != nil || len(rows) == 0 {
		return frozenBatch{}, errors.New("offline batch unavailable")
	}
	return frozenBatch{revision: "published-v1", rows: rows}, nil
}

// Exact names only. No catalog expansion, alias resolution or connection
// factory is reachable through this result-only view.
func (b frozenBatch) page(op string, a arguments) (batchPage, error) {
	devices, names := batchDevices(), batchNames()
	if a.Device != "" && !slices.Contains(devices, a.Device) || a.Name != "" && !slices.Contains(names, a.Name) {
		return batchPage{}, errors.New("batch selection unavailable")
	}
	rows := make([]batchRow, 0, len(b.rows))
	for _, row := range b.rows {
		if !slices.Contains(devices, row.Device) || !slices.Contains(names, row.Name) {
			continue
		}
		if (a.Device == "" || a.Device == row.Device) && (a.Name == "" || a.Name == row.Name) {
			rows = append(rows, row)
		}
	}
	if len(rows) == 0 {
		return batchPage{}, errors.New("batch selection unavailable")
	}
	return makeBatchPage(op, b.revision, rows, a)
}
