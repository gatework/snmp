package main

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/gatework/snmp"
)

// Method discovery never grants MCP permissions. This host explicitly
// publishes a small set of queries from its synthetic, read-only asset.
func publishedMethods(leavesOnly bool) []string {
	names := []string{"IF-MIB::ifName", "Q-BRIDGE-MIB::dot1qTpFdbPort", "SNMPv2-MIB::sysName"}
	if !leavesOnly {
		names = append(names, "ports.name")
	}
	return names
}

func (s *service) methodPage(ctx context.Context, op string, a arguments) (snmp.ResultPage, error) {
	d := s.client.Device()
	result, err := methodRows(ctx, d, op, a)
	if err != nil {
		return snmp.ResultPage{}, err
	}
	// Only the offline fixture has a fixed observation time and revision.
	// Live hosts must page a retained result rather than repeat a read.
	filter := fmt.Sprintf("%t/%q/%q/%q/%q", a.tool, a.Name, a.Symbol, a.Index, a.Prefix)
	report := snmp.MethodReport(op, filter, result.ObservedAt, result.Completion, result.Data)
	snapshot := fmt.Sprintf("fixture-v1-%d-%s", s.revision, d.Catalog().Version())
	page, err := report.Page(snmp.PageRequest{Device: defaultDevice, Snapshot: snapshot, Limit: a.Limit, Cursor: a.Cursor})
	if err == nil && result.Completion != snmp.Complete {
		page.Issues = append(page.Issues, "method_"+page.Completion)
	}
	return page, err
}

func methodRows(ctx context.Context, d *snmp.Device, op string, a arguments) (snmp.Sample[[]snmp.ResultRow], error) {
	r := snmp.Sample[[]snmp.ResultRow]{Completion: snmp.Complete}
	methods := d.Methods()
	switch op {
	case "mib.inspect":
		dir := d.Catalog()
		key := snmp.Symbol(a.Symbol)
		if obj, ok := dir.Lookup(key); ok {
			r.Data = []snmp.ResultRow{mibRow(obj)}
			return r, nil
		}
		for _, column := range dir.Columns(key) {
			if obj, ok := dir.Lookup(column); ok {
				r.Data = append(r.Data, mibRow(obj))
			}
		}
		if len(r.Data) == 0 {
			return r, errors.New("unknown MIB definition")
		}
		return r, nil
	case "method.list":
		names := publishedMethods(false)
		if !a.tool {
			names = append(names, methods.Names()...)
			slices.Sort(names)
			names = slices.Compact(names)
		}
		for _, name := range names {
			if m, err := methods.Resolve(name); err == nil {
				r.Data = append(r.Data, methodRow(m.Describe()))
			}
		}
		return r, nil
	}
	m, err := methods.Resolve(a.Name)
	if err != nil {
		return r, errors.New("unknown, ambiguous or unsupported read method")
	}
	switch op {
	case "method.describe":
		desc := m.Describe()
		r.Data = append(r.Data, methodRow(desc))
		for _, obj := range desc.Objects {
			r.Data = append(r.Data, mibRow(obj))
		}
	case "method.check":
		check, e := m.Check(ctx)
		err = e
		r.ObservedAt = demoReader{}.SnapshotTime()
		r.Completion = check.Completion
		r.Data = []snmp.ResultRow{{Kind: "method", Name: a.Name, Summary: fmt.Sprintf("observed=%t rows=%d", check.Observed, check.Rows)}}
	case "method.read":
		return readMethod(ctx, m, a)
	default:
		return r, errors.New("unknown operation")
	}
	return r, methodFailure(err, r.Completion)
}

func readMethod(ctx context.Context, m snmp.Method, a arguments) (snmp.Sample[[]snmp.ResultRow], error) {
	var data snmp.Sample[[]snmp.MethodRow]
	var err error
	switch {
	case a.Index != "":
		data, err = m.At(ctx, a.Index)
	case a.Prefix != "":
		data, err = m.Prefix(ctx, a.Prefix)
	default:
		data, err = m.Read(ctx)
	}
	out := snmp.Sample[[]snmp.ResultRow]{Completion: data.Completion, ObservedAt: data.ObservedAt}
	for _, v := range data.Data {
		out.Data = append(out.Data, methodValueRow(a.Name, v))
	}
	return out, methodFailure(err, out.Completion)
}

func methodValueRow(name string, v snmp.MethodRow) snmp.ResultRow {
	row := snmp.ResultRow{Kind: "value", Name: name, Index: v.Index, Source: v.Symbol}
	switch v.Value.State {
	case snmp.Present:
		row.State = "present"
		row.Summary = valueText(v.Value.Value)
	case snmp.Unknown:
		row.State = "unknown"
	case snmp.Invalid:
		row.State = "invalid"
	case snmp.Absent:
		row.State = "absent"
	}
	return row
}

// Keep incomplete observations, but suppress implementation and transport
// diagnostics from the CLI and from the tool's structured output.
func methodFailure(err error, status snmp.Completion) error {
	if err == nil || status == snmp.Partial || status == snmp.Unsupported {
		return nil
	}
	if errors.Is(err, snmp.ErrMalformed) {
		return errors.New("invalid method selection or INDEX")
	}
	return errors.New("method observation failed")
}

func methodRow(desc snmp.MethodDescriptor) snmp.ResultRow {
	info := []string{desc.Kind}
	if desc.Schema.Index != "" {
		info = append(info, "index="+desc.Schema.Index)
	}
	if desc.Rule != "" {
		info = append(info, "rule="+desc.Rule)
	}
	if desc.Kind == "table" {
		info = append(info, fmt.Sprintf("columns=%d", len(desc.Objects)))
	}
	if desc.Kind == "business" {
		for _, src := range desc.Sources {
			if src.Symbol != "" {
				info = append(info, string(src.Symbol))
			}
			if src.Algorithm != "" {
				info = append(info, src.Algorithm)
			}
		}
	}
	return snmp.ResultRow{Kind: "method", Name: desc.Name, Summary: strings.Join(info, " ")}
}

func mibRow(o snmp.MIBObject) snmp.ResultRow {
	fields := []string{o.OID}
	if o.Type != "" {
		fields = append(fields, o.Type)
	}
	if o.Syntax != "" && o.Syntax != o.Type {
		fields = append(fields, o.Syntax)
	}
	if o.Access != "" {
		fields = append(fields, o.Access)
	}
	if o.Units != "" {
		fields = append(fields, "units="+o.Units)
	}
	if o.Table != "" {
		fields = append(fields, "table="+o.Table)
	}
	if o.Augments != "" {
		fields = append(fields, "augments="+o.Augments)
	}
	if len(o.Enums) > 8 {
		fields = append(fields, fmt.Sprintf("labels=%d", len(o.Enums)))
	} else {
		for _, name := range slices.Sorted(maps.Keys(o.Enums)) {
			fields = append(fields, fmt.Sprintf("%s(%d)", name, o.Enums[name]))
		}
	}
	if o.Entry != "" {
		fields = append(fields, "entry="+o.Entry)
	}
	var parts []string
	for _, p := range o.Indexes {
		index := p.Module + "::" + p.Name
		if p.Implied {
			index = "IMPLIED " + index
		}
		parts = append(parts, index)
	}
	if len(parts) != 0 {
		fields = append(fields, "INDEX("+strings.Join(parts, ", ")+")")
	}
	return snmp.ResultRow{Kind: "mib", Name: o.Module + "::" + o.Name, State: o.Kind, Summary: strings.Join(fields, " ")}
}

func valueText(v snmp.Value) string {
	switch v.Kind {
	case snmp.Integer:
		return strconv.FormatInt(v.Int, 10)
	case snmp.Unsigned:
		return strconv.FormatUint(v.Uint, 10)
	case snmp.ObjectID:
		return string(v.OID)
	case snmp.Octets:
		if utf8.Valid(v.Bytes) && safeText(string(v.Bytes)) == string(v.Bytes) {
			return string(v.Bytes)
		}
		return "0x" + hex.EncodeToString(v.Bytes)
	case snmp.Address:
		if ip, ok := netip.AddrFromSlice(v.Bytes); ok {
			return ip.String()
		}
	case snmp.Missing, snmp.UnknownKind:
		return ""
	}
	return ""
}
