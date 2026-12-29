// Command snmp demonstrates read-only CLI and MCP access to offline devices.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
)

const (
	exitFailure  = 1
	exitUsage    = 2
	exitPartial  = 3
	exitCanceled = 130
)

func main() { os.Exit(entrypoint()) }

func entrypoint() int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	// An idle stdio server can be blocked in Read when the user interrupts.
	unblock := context.AfterFunc(ctx, func() { _ = os.Stdin.Close() })
	defer unblock()
	return run(ctx, os.Args[1:], os.Stdin, os.Stdout, os.Stderr)
}

func run(ctx context.Context, args []string, in io.Reader, out, diagnostics io.Writer) int {
	if ctx.Err() != nil {
		return exitCanceled
	}
	cmd, err := parseCLI(args, out)
	if err != nil {
		fmt.Fprintln(diagnostics, "snmp:", err)
		return exitUsage
	}
	if cmd.name == "" {
		return 0
	}
	if cmd.file != "" {
		cmd.args.Plan, err = readPlan(cmd.file, in)
		if ctx.Err() != nil {
			return exitCanceled
		}
		if err != nil {
			fmt.Fprintln(diagnostics, "snmp:", err)
			return exitFailure
		}
	}
	s, err := newDemo(ctx)
	if err != nil {
		if ctx.Err() != nil {
			return exitCanceled
		}
		fmt.Fprintln(diagnostics, "snmp: offline fixture unavailable")
		return exitFailure
	}
	var status int
	if cmd.name == "mcp" {
		err = serveMCP(ctx, s, in, out)
	} else {
		status, err = cmd.invoke(ctx, s, out, diagnostics)
	}
	closeErr := s.close()
	if ctx.Err() != nil || errors.Is(err, context.Canceled) {
		return exitCanceled
	}
	if err != nil {
		fmt.Fprintln(diagnostics, "snmp:", safeText(err.Error()))
		if status == exitUsage {
			return exitUsage
		}
		return exitFailure
	}
	if closeErr != nil {
		fmt.Fprintln(diagnostics, "snmp: failed to release offline fixture")
		return exitFailure
	}
	return status
}
