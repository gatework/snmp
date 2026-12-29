package main

import (
	"crypto/sha256"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"

	"github.com/gatework/snmp"
)

//go:embed testdata/counters.json
var counterRecording []byte

type publishedCounters struct {
	Device   string             `json:"device"`
	Counters []snmp.ResultRowV2 `json:"counters"`
	Rates    []snmp.ResultRowV2 `json:"rates"`
}

// Authorization is independent of pagination. Neither a cursor nor the tool
// arguments can change the device, past observations or comparison bounds.
func frozenCounters(op string, a arguments, req snmp.PageRequest) (snmp.Report, snmp.PageRequest, error) {
	var recording publishedCounters
	if json.Unmarshal(counterRecording, &recording) != nil || recording.Device != defaultDevice || a.IfIndex > 2 {
		return snmp.Report{}, req, errors.New("counter observation unavailable")
	}
	src := recording.Counters
	if op == "port.rates" {
		src = recording.Rates
	}
	var rows []snmp.ResultRowV2
	for _, row := range src {
		if row.IfIndex < 1 || row.IfIndex > 2 || row.Counter == nil {
			return snmp.Report{}, req, errors.New("invalid frozen counter observation")
		}
		if a.IfIndex == 0 || a.IfIndex == row.IfIndex {
			rows = append(rows, row)
		}
	}
	if len(rows) == 0 {
		return snmp.Report{}, req, errors.New("counter observation unavailable")
	}
	req.Snapshot = fmt.Sprintf("counters-v2-%x", sha256.Sum256(counterRecording))
	return snmp.EvidenceReport(op, strconv.Itoa(int(a.IfIndex)), rows[0].Counter.EndedAt, snmp.Complete, rows), req, nil
}
