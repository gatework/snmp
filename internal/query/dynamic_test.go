package query

import (
	"context"
	"errors"
	"fmt"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/gatework/snmp/internal/collect"
	"github.com/gatework/snmp/internal/model"
	"github.com/gatework/snmp/internal/replay"
	"github.com/gatework/snmp/internal/schema"
)

const (
	dynFDB    model.Symbol = "Q-BRIDGE-MIB::dot1qTpFdbPort"
	dynLog    model.Symbol = "NET-SNMP-AGENT-MIB::nsLogType"
	dynIfName model.Symbol = "IF-MIB::ifName"
)

func dynamicReplay(tb testing.TB, s model.Symbol, suffixes map[model.Index]model.Value, coverage model.Completion) *replay.Replay {
	tb.Helper()
	o, err := (schema.Catalog{}).Resolve(s)
	if err != nil {
		tb.Fatal(err)
	}
	var records []model.VarBind
	for k, value := range suffixes {
		oid := o
		if k != "" {
			oid += "." + model.OID(k)
		}
		records = append(records, model.VarBind{OID: oid, Value: value})
	}
	r, err := replay.NewReplay(records, map[model.OID]model.Completion{o: coverage}, time.Unix(123, 0))
	if err != nil {
		tb.Fatal(err)
	}
	return r
}

func TestCheckLeaf(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		s    model.Symbol
		sel  Selection
		want error
	}{
		{"SNMPv2-MIB::sysORLastChange", Selection{}, nil},
		{"SNMPv2-MIB::sysName", Selection{Exact: "0"}, model.ErrMalformed},
		{dynFDB, Selection{Exact: "100.0.1.2.3.4.5"}, nil},
		{dynFDB, Selection{Exact: "100"}, model.ErrMalformed},
		{dynFDB, Selection{Prefix: "100"}, nil},
		{dynFDB, Selection{Prefix: "100.1"}, model.ErrMalformed},
		{dynFDB, Selection{Prefix: "0100"}, model.ErrMalformed},
		{dynIfName, Selection{Exact: "0"}, model.ErrMalformed},
		{dynIfName, Selection{Exact: "1", Prefix: "2"}, model.ErrMalformed},
		{dynLog, Selection{Exact: "1"}, nil},
		{dynLog, Selection{Prefix: "1"}, nil},
		{"UCD-SNMP-MIB::laLoadFloat", Selection{}, model.ErrUnsupported},
		{"IF-MIB::ifEntry", Selection{}, model.ErrUnsupported},
		{"UNKNOWN::test", Selection{}, model.ErrUnsupported},
	} {
		err := CheckLeaf(schema.Catalog{}, tc.s, tc.sel)
		if !errors.Is(err, tc.want) {
			t.Errorf("CheckLeaf %s %+v = %v, want %v", tc.s, tc.sel, err, tc.want)
		}
	}
	if LeafKind("COUNTER64") != model.Unsigned || LeafKind("OPAQUE") != model.UnknownKind {
		t.Fatal("unsupported type")
	}
}

func TestLeafRetainsWireAndCoverage(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		s          model.Symbol
		suffix     model.Index
		v          model.Value
		state      model.State
		completion model.Completion
		want       error
	}{
		{"SNMPv2-MIB::sysORLastChange", "", model.Value{Kind: model.Unsigned, BERType: 0x43, Uint: 33}, model.Present, model.Complete, nil},
		{"SNMPv2-MIB::sysORLastChange", "", model.Value{Kind: model.Unsigned, BERType: 0x41, Uint: 33}, model.Invalid, model.Partial, model.ErrMalformed},
		{"SNMPv2-MIB::sysORDescr", "1", model.Value{Kind: model.Octets, Bytes: []byte("test")}, model.Present, model.Complete, nil},
		{"SNMPv2-MIB::sysName", "", model.Value{Kind: model.Octets, Bytes: []byte(strings.Repeat("x", 256))}, model.Invalid, model.Partial, model.ErrMalformed},
		{"CISCO-PROCESS-MIB::cpmCPUTotal5secRev", "2", model.Value{Kind: model.Unsigned, Uint: 101}, model.Invalid, model.Partial, model.ErrMalformed},
		{"IF-MIB::ifIndex", "1", model.Value{Kind: model.Unsigned, Uint: 1}, model.Present, model.Complete, nil},
		{"IF-MIB::ifIndex", "1", model.Value{Kind: model.Unsigned, Uint: 1, BERType: 2}, model.Invalid, model.Partial, model.ErrMalformed},
		{"IF-MIB::ifHCInOctets", "1", model.Value{Kind: model.Unsigned, Uint: math.MaxUint64}, model.Present, model.Complete, nil},
		{dynIfName, "2", model.Value{Kind: model.Missing, BERType: 0x80}, model.Unknown, model.Unsupported, model.ErrUnsupported},
		{dynIfName, "2", model.Value{Kind: model.Missing, BERType: 0x81}, model.Absent, model.Complete, nil},
	} {
		r := dynamicReplay(t, tc.s, map[model.Index]model.Value{tc.suffix: tc.v}, model.Complete)
		got, err := ReadLeaf(t.Context(), r, schema.Catalog{}, tc.s, Selection{Exact: tc.suffix})
		row := got.Data[tc.suffix]
		if !errors.Is(err, tc.want) || got.Completion != tc.completion || row.State != tc.state || got.ObservedAt.Unix() != 123 {
			t.Errorf("%s %+v -> %+v %v", tc.s, tc.v, got, err)
		}
		if tc.state != model.Unknown && (row.Value.Kind != tc.v.Kind || row.Value.Uint != tc.v.Uint || row.Value.BERType != tc.v.BERType) {
			t.Fatal(row, tc.v)
		}
	}
}

func TestLeafWalkKeepsInvalidRaw(t *testing.T) {
	t.Parallel()
	r := dynamicReplay(t, dynIfName, map[model.Index]model.Value{
		"1": {Kind: model.Integer, Int: 5},
		"2": {Kind: model.Octets, Bytes: []byte("eth2")},
	}, model.Complete)
	got, err := ReadLeaf(t.Context(), r, schema.Catalog{}, dynIfName, Selection{})
	if !errors.Is(err, model.ErrMalformed) || !errors.Is(err, model.ErrIncomplete) || got.Completion != model.Partial || got.Data["1"].State != model.Invalid || got.Data["1"].Value.Int != 5 || got.Data["2"].State != model.Present {
		t.Fatal(got, err)
	}
}

func TestLeafPrefixRestoresKeysAndScope(t *testing.T) {
	t.Parallel()
	for _, status := range []model.Completion{model.Complete, model.Partial, model.Unverified} {
		r := dynamicReplay(t, dynFDB, map[model.Index]model.Value{
			"2.0.1.2.3.4.5":  {Kind: model.Integer, Int: 7},
			"20.0.1.2.3.4.5": {Kind: model.Integer, Int: 8},
		}, status)
		got, err := ReadLeaf(t.Context(), r, schema.Catalog{}, dynFDB, Selection{Prefix: "2"})
		if got.Completion != status || len(got.Data) != 1 || got.Data["2.0.1.2.3.4.5"].Value.Int != 7 ||
			(status == model.Complete) != (err == nil) || (status == model.Unverified) != errors.Is(err, model.ErrOfflineMiss) {
			t.Fatal(got, err)
		}
	}
}

func TestLeafPrefixIncludesEmptyImpliedTail(t *testing.T) {
	t.Parallel()
	for _, include := range []bool{true, false} {
		values := map[model.Index]model.Value{"2.65": {Kind: model.Integer, Int: 1}, "3.65": {Kind: model.Integer, Int: 2}}
		if include {
			values["2"] = model.Value{Kind: model.Integer, Int: 3}
		}
		r := dynamicReplay(t, dynLog, values, model.Complete)
		got, err := ReadLeaf(t.Context(), collect.New(r), schema.Catalog{}, dynLog, Selection{Prefix: "2"})
		_, hasEmpty := got.Data["2"]
		if err != nil || got.Completion != model.Complete || hasEmpty != include || len(got.Data) != len(values)-1 || got.Data["2.65"].Value.Int != 1 {
			t.Fatal(got, err)
		}
		exact, err := ReadLeaf(t.Context(), r, schema.Catalog{}, dynLog, Selection{Exact: "2"})
		if err != nil || len(exact.Data) != 1 || (exact.Data["2"].State == model.Present) != include {
			t.Fatal(exact, err)
		}
	}
}

type prefixSpy struct {
	*replay.Replay
	root model.OID
}

func (s *prefixSpy) WalkNext(ctx context.Context, root model.OID, yield func(model.Index, model.Value) error) (model.Observation, error) {
	s.root = root
	return s.Walk(ctx, root, yield)
}

func TestLeafPrefixRetainsColumnPolicy(t *testing.T) {
	t.Parallel()
	dir := schema.Catalog{}
	column, err := dir.Resolve(dynFDB)
	if err != nil {
		t.Fatal(err)
	}
	r := &prefixSpy{Replay: dynamicReplay(t, dynFDB, nil, model.Complete)}
	op := collect.New(r).Begin(t.Context(), func(root model.OID) bool { return root == column })
	_, err = ReadLeaf(t.Context(), op, dir, dynFDB, Selection{Prefix: "7"})
	if err != nil || r.root != column+".7" {
		t.Fatal(err, r.root)
	}
}

func TestLeafPrefixRetainsPartialImpliedDescendants(t *testing.T) {
	t.Parallel()
	r := dynamicReplay(t, dynLog, map[model.Index]model.Value{"2.65": {Kind: model.Integer, Int: 1}}, model.Partial)
	got, err := ReadLeaf(t.Context(), r, schema.Catalog{}, dynLog, Selection{Prefix: "2"})
	if !errors.Is(err, model.ErrIncomplete) || !errors.Is(err, model.ErrOfflineMiss) || got.Completion != model.Partial || got.Data["2.65"].State != model.Present {
		t.Fatal(got, err)
	}
}

func BenchmarkReadLeaf(b *testing.B) {
	rows := make(map[model.Index]model.Value, 1024)
	for i := range 1024 {
		k := model.Index(fmt.Sprintf("%d.0.1.2.3.4.%d", i/32, i%32))
		rows[k] = model.Value{Kind: model.Integer, Int: 1}
	}
	r := dynamicReplay(b, dynFDB, rows, model.Complete)
	for _, tc := range []struct {
		name string
		sel  Selection
		size int
	}{
		{"full", Selection{}, 1024},
		{"prefix", Selection{Prefix: "10"}, 32},
		{"exact", Selection{Exact: "10.0.1.2.3.4.5"}, 1},
	} {
		b.Run(tc.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				got, err := ReadLeaf(b.Context(), r, schema.Catalog{}, dynFDB, tc.sel)
				if err != nil || len(got.Data) != tc.size {
					b.Fatal(err, len(got.Data))
				}
			}
		})
	}
}

func TestLeafUntaggedObjectIDKeepsOriginalSpelling(t *testing.T) {
	t.Parallel()
	const oid model.OID = ".1.3.6.1.4.1.9"
	const symbol model.Symbol = "SNMPv2-MIB::sysObjectID"
	for _, tc := range []struct {
		v    model.Value
		want model.State
	}{
		{model.Value{Kind: model.ObjectID, OID: oid}, model.Present},
		{model.Value{Kind: model.ObjectID, OID: oid, BERType: 6}, model.Invalid},
		{model.Value{Kind: model.ObjectID, OID: ".1.50"}, model.Invalid},
	} {
		r := dynamicReplay(t, symbol, map[model.Index]model.Value{"": tc.v}, model.Complete)
		got, err := ReadLeaf(t.Context(), r, schema.Catalog{}, symbol, Selection{})
		row := got.Data[""]
		if row.Value.OID != tc.v.OID || row.State != tc.want || errors.Is(err, model.ErrMalformed) != (tc.want == model.Invalid) {
			t.Fatal(got, err)
		}
	}
}
