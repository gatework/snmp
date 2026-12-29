package main

import (
	"context"

	"github.com/gatework/snmp/internal/mib"
	"github.com/gatework/snmp/internal/mibcompile"
)

// Keep report serialization local to the command.
type diagnostics struct {
	issues [][]string
	counts map[[2]string]int
}

func compile(ctx context.Context, s *source, modules []string, d *diagnostics) (map[string][]mib.Object, error) {
	data, report, err := mibcompile.Compile(ctx, s, modules)
	d.counts = report.Counts
	for _, issue := range report.Issues {
		d.issues = append(d.issues, []string{issue.Module, issue.Symbol, issue.Message})
	}
	return data, err
}
