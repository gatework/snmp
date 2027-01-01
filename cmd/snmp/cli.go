package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"
	"unicode"

	"github.com/gatework/snmp"
)

type command struct {
	name         string
	version      int
	args         arguments
	file, output string
}

func help(out io.Writer) {
	fmt.Fprintln(out, "Usage: snmp <resource> <action> [flags]\n\nOffline examples for edge-01 and a three-device batch. Use --help after a command to see its flags.")
	for _, op := range cliOperations() {
		fmt.Fprintf(out, "  %-20s %s\n", strings.ReplaceAll(op.name, ".", " "), op.description)
	}
	fmt.Fprintln(out, "  mcp                  Serve read-only MCP tools over stdio.")
	fmt.Fprintln(out, "\nExamples:\n  snmp mib inspect IF-MIB::ifName\n  snmp method read ports.name --index 1\n  snmp batch read ports.duplex\n  snmp batch read IF-MIB::ifName --index 12 --output json\n  snmp node locate --ip 192.0.2.10\n  snmp port observe --port eth1 --output json\n  snmp port rates --if-index 1\n  snmp change preview --if-index 1 --alias desk-1")
}

func parseCLI(args []string, out io.Writer) (command, error) {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		help(out)
		return command{}, nil
	}
	if args[0] == "mcp" && len(args) == 1 {
		return command{name: "mcp"}, nil
	}
	if len(args) < 2 {
		return command{}, errors.New("expected an action, see snmp --help")
	}
	op, ok := findOperation(cliOperations(), args[0]+"."+args[1])
	if !ok {
		return command{}, errors.New("unknown command, see snmp --help")
	}
	cmd := command{name: op.name, args: arguments{Device: defaultDevice}}
	flags := flag.NewFlagSet("snmp "+args[0]+" "+args[1], flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	cmd.options(flags, op)
	params := args[2:]
	if len(params) > 0 && !strings.HasPrefix(params[0], "-") && (slices.Contains(op.fields, "name") || slices.Contains(op.fields, "symbol")) {
		key := "--name"
		if op.name == "mib.inspect" {
			key = "--symbol"
		}
		params = append([]string{key}, params...)
	}
	if err := flags.Parse(params); errors.Is(err, flag.ErrHelp) {
		fmt.Fprintf(out, "Usage: %s [flags]\n\n%s\n", flags.Name(), op.description)
		flags.SetOutput(out)
		flags.PrintDefaults()
		return command{}, nil
	} else if err != nil || flags.NArg() != 0 {
		return command{}, fmt.Errorf("invalid arguments, see %s --help", flags.Name())
	}
	seen := map[string]bool{}
	flags.Visit(func(f *flag.Flag) {
		key := strings.ReplaceAll(f.Name, "-", "_")
		if key == "file" {
			key = "plan"
		}
		seen[key] = true
	})
	if cmd.output != "table" && cmd.output != "json" {
		return command{}, errors.New("output must be table or json")
	}
	if !seen["result_version"] && cmd.output == "table" && cmd.name == "method.read" {
		cmd.version = 2
	}
	if cmd.version != 2 && (cmd.version != 1 || op.counterTool()) {
		return command{}, errors.New("invalid result version for command")
	}
	if op.name == "plan.review" && cmd.file == "" {
		return command{}, errors.New("provide --file PATH or --file -")
	}
	if err := op.validate(cmd.args, seen); err != nil {
		return command{}, err
	}
	return cmd, nil
}

func (cmd *command) options(flags *flag.FlagSet, op operation) {
	a := &cmd.args
	if op.counterTool() {
		flags.IntVar(&cmd.version, "result-version", 2, "result schema version (2 only)")
	} else {
		flags.IntVar(&cmd.version, "result-version", 1, "result schema version (1 or 2)")
	}
	flags.StringVar(&cmd.output, "output", "table", "output format: table or json")
	for _, field := range op.fields {
		switch field {
		case "symbol":
			flags.StringVar(&a.Symbol, "symbol", "", "qualified MODULE::object (or first argument)")
		case "name":
			flags.StringVar(&a.Name, "name", "", "business name, MODULE::object or numeric OID (or first argument)")
		case "index", "prefix":
			flags.Func(field, "canonical dotted suffix at an INDEX component boundary", func(value string) error {
				if field == "index" {
					a.Index = snmp.Index(value)
				} else {
					a.Prefix = snmp.Index(value)
				}
				return nil
			})
		case "device":
			flags.StringVar(&a.Device, "device", defaultDevice, "authorized offline device identifier")
		case "cursor":
			flags.StringVar(&a.Cursor, "cursor", "", "continuation token for this snapshot")
		case "limit":
			flags.IntVar(&a.Limit, "limit", 25, "maximum rows, 1 to 100")
		case "mac":
			flags.StringVar(&a.MAC, "mac", "", "Ethernet MAC address")
		case "ip":
			flags.StringVar(&a.IP, "ip", "", "IPv4 or IPv6 address")
		case "port":
			flags.StringVar(&a.Port, "port", "", "exact port key")
		case "alias":
			flags.StringVar(&a.Alias, "alias", "", "proposed interface alias")
		case "plan":
			flags.StringVar(&cmd.file, "file", "", "plan JSON file, or - for stdin")
		case "if_index":
			flags.Func("if-index", "positive numeric interface index", func(s string) error {
				n, err := strconv.ParseUint(s, 10, 31)
				a.IfIndex = snmp.IfIndex(n)
				return err
			})
		}
	}
}

func readPlan(path string, in io.Reader) (json.RawMessage, error) {
	if path != "-" {
		f, err := os.Open(path)
		if err != nil {
			return nil, errors.New("cannot open plan file")
		}
		defer f.Close()
		in = f
	}
	data, err := io.ReadAll(io.LimitReader(in, maxPlanBytes+1))
	if err != nil || !validPlan(data) {
		return nil, errors.New("expected a plan JSON object of at most 1 MiB")
	}
	return data, nil
}

func validPlan(data []byte) bool {
	return len(data) <= maxPlanBytes && bytes.HasPrefix(bytes.TrimSpace(data), []byte("{")) && json.Valid(data)
}

func (cmd *command) invoke(ctx context.Context, s *service, out, diag io.Writer) (int, error) {
	if strings.HasPrefix(cmd.name, "batch.") {
		return cmd.invokeBatch(ctx, out)
	}
	if cmd.version == 2 {
		page, err := s.callV2(ctx, cmd.name, cmd.args)
		if err != nil {
			return exitFailure, err
		}
		if cmd.output == "json" {
			return pageExit(page.Completion, json.NewEncoder(out).Encode(page))
		}
		return writePage(out, diag, forTable(page), "table")
	}
	page, err := s.call(ctx, cmd.name, cmd.args)
	if err != nil {
		return exitFailure, err
	}
	return writePage(out, diag, page, cmd.output)
}

func writePage(out, diag io.Writer, page snmp.ResultPage, output string) (int, error) {
	var err error
	if output == "json" {
		err = json.NewEncoder(out).Encode(page)
	} else {
		err = table(out, page)
		for _, issue := range page.Issues {
			fmt.Fprintln(diag, "snmp:", safeText(issue))
		}
	}
	return pageExit(page.Completion, err)
}

func forTable(page snmp.ResultPageV2) snmp.ResultPage {
	out := snmp.ResultPage{Device: page.Device, Operation: page.Operation, Snapshot: page.Snapshot, ObservedAt: page.ObservedAt, Completion: page.Completion, Issues: page.Issues, Next: page.Next}
	for _, r := range page.Rows {
		if r.SourceIndex != "" {
			r.Source += "." + snmp.Symbol(r.SourceIndex)
		}
		if r.Derived {
			r.Summary += " (derived)"
		}
		out.Rows = append(out.Rows, r.ResultRow)
	}
	return out
}

func pageExit(completion string, err error) (int, error) {
	if err != nil {
		return exitFailure, errors.New("cannot write output")
	}
	switch completion {
	case "complete":
		return 0, nil
	case "partial":
		return exitPartial, nil
	default:
		return exitFailure, nil
	}
}

func safeText(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return '�'
		}
		return r
	}, s)
}

func table(out io.Writer, page snmp.ResultPage) error {
	var buf bytes.Buffer
	fmt.Fprintf(&buf, "%s  %s  %s", safeText(page.Device), safeText(page.Operation), safeText(page.Completion))
	if !page.ObservedAt.IsZero() {
		fmt.Fprintf(&buf, "  %s", page.ObservedAt.UTC().Format(time.RFC3339))
	} else if page.Snapshot != "" {
		fmt.Fprintf(&buf, "  %s", safeText(page.Snapshot))
	}
	buf.WriteByte('\n')
	w := tabwriter.NewWriter(&buf, 0, 0, 2, ' ', 0)
	methods := strings.HasPrefix(page.Operation, "method.") || page.Operation == "mib.inspect" || page.Operation == "port.counters" || page.Operation == "port.rates"
	reasons := page.Operation == "node.locate" || slices.ContainsFunc(page.Rows, func(row snmp.ResultRow) bool { return len(row.Evidence)+len(row.Barriers) > 0 })
	header := "KIND\tIFINDEX\tNAME\tMAC\tIP\tVLANS\tSUMMARY"
	if methods {
		header = "KIND\tNAME\tINDEX\tSOURCE\tSTATE\tSUMMARY"
	}
	if reasons {
		header += "\tEVIDENCE\tBARRIERS"
	}
	fmt.Fprintln(w, header)
	for _, row := range page.Rows {
		index := "-"
		if row.IfIndex != 0 {
			index = strconv.FormatUint(uint64(row.IfIndex), 10)
		}
		ip := row.IP
		if row.Zone != nil {
			ip += "%" + strconv.FormatUint(uint64(*row.Zone), 10)
		}
		fields := []string{row.Kind, index, row.Name, row.MAC, ip, vlanText(row.VLANs), row.Summary}
		if methods {
			fields = []string{row.Kind, row.Name, string(row.Index), string(row.Source), row.State, row.Summary}
		}
		if reasons {
			fields = append(fields, reasonText(row.Evidence), reasonText(row.Barriers))
		}
		for i, text := range fields {
			if text == "" {
				fields[i] = "-"
			} else {
				fields[i] = safeText(text)
			}
		}
		fmt.Fprintln(w, strings.Join(fields, "\t"))
	}
	if err := w.Flush(); err != nil {
		return err
	}
	if page.Next != "" {
		fmt.Fprintf(&buf, "Next page: --cursor %s\n", safeText(page.Next))
	}
	_, err := buf.WriteTo(out)
	return err
}

func reasonText(reasons []snmp.LocationReason) string {
	labels := make([]string, len(reasons))
	for i, r := range reasons {
		labels[i] = string(r)
	}
	return strings.Join(labels, ",")
}

func vlanText(ids []snmp.VLANIndex) string {
	const visible = 5
	labels := make([]string, min(len(ids), visible))
	for i := range labels {
		labels[i] = strconv.FormatUint(uint64(ids[i]), 10)
	}
	if len(ids) > visible {
		labels = append(labels, fmt.Sprintf("+%d", len(ids)-visible))
	}
	return strings.Join(labels, ",")
}
