package query

import (
	"errors"
	"testing"

	"github.com/gatework/snmp/internal/model"
	"github.com/gatework/snmp/internal/schema"
)

func TestTypedGetUsesObservationEvidence(t *testing.T) {
	t.Parallel()
	spec := Scalar[uint64]{Symbol: "SNMPv2-MIB::sysUpTime", Decode: Uint64}
	for _, tc := range []struct {
		v     model.Value
		state model.State
		err   error
	}{
		{model.Value{Kind: model.Unsigned, Uint: 42, BERType: 0x41}, model.Invalid, model.ErrMalformed},
		{model.Value{Kind: model.Unsigned, Uint: 42, BERType: 0x43}, model.Present, nil},
		{model.Value{Kind: model.Integer, Int: 42}, model.Present, nil},
		{model.Value{Kind: model.Missing}, model.Absent, nil},
		{model.Value{Kind: model.Missing, BERType: 0x81}, model.Absent, nil},
		{model.Value{Kind: model.Missing, BERType: 0x80}, model.Unknown, model.ErrNoSuchObject},
	} {
		r := dynamicReplay(t, spec.Symbol, map[model.Index]model.Value{"": tc.v}, model.Complete)
		f, err := Get(t.Context(), r, schema.Catalog{}, spec)
		if !errors.Is(err, tc.err) || f.State != tc.state || f.State == model.Present && f.Value != 42 {
			t.Errorf("value=%+v field=%+v err=%v", tc.v, f, err)
		}
	}
}

func TestTypedColumnUsesCatalogBeforeDecoder(t *testing.T) {
	t.Parallel()
	dir := schema.Catalog{}
	spec := Column[uint64]{Symbol: "IF-MIB::ifInErrors", Decode: Uint64}
	r := dynamicReplay(t, spec.Symbol, map[model.Index]model.Value{
		"1": {Kind: model.Unsigned, Uint: 7, BERType: 0x43},
		"2": {Kind: model.Unsigned, Uint: 9, BERType: 0x41},
	}, model.Complete)
	col, err := ReadColumn(t.Context(), r, dir, spec)
	if !errors.Is(err, model.ErrMalformed) || col.Completion != model.Partial || col.Data["1"].State != model.Invalid || col.Data["2"].Value != 9 {
		t.Fatal(col, err)
	}
	root, err := dir.Resolve(spec.Symbol)
	if err != nil {
		t.Fatal(err)
	}
	reg, err := model.NewRegistry(model.Object{Symbol: spec.Symbol, OID: root})
	if err != nil {
		t.Fatal(err)
	}
	col, err = ReadColumn(t.Context(), r, reg, spec)
	if err != nil || col.Completion != model.Complete || col.Data["1"].Value != 7 {
		t.Fatalf("a numeric registry has no wire metadata: %v %v", col, err)
	}
}

func TestSelectionReadInstance(t *testing.T) {
	t.Parallel()
	dir := schema.Catalog{}
	spec := Column[string]{Symbol: dynIfName, Decode: Text}
	r := dynamicReplay(t, spec.Symbol, map[model.Index]model.Value{
		"1": {Kind: model.Octets, Bytes: []byte("eth1")},
		"2": {Kind: model.Octets, Bytes: []byte("eth2"), BERType: 0x41},
	}, model.Complete)
	for _, key := range []model.Index{"", "1.2", "0", "2147483648"} {
		if _, err := (Selection{Exact: key}).ReadInstance(t.Context(), r, dir, spec); !errors.Is(err, model.ErrMalformed) {
			t.Errorf("key %q: %v", key, err)
		}
	}
	if f, err := (Selection{Exact: "1"}).ReadInstance(t.Context(), r, dir, spec); err != nil || f.State != model.Present || f.Value != "eth1" {
		t.Fatal(f, err)
	}
	if f, err := (Selection{Exact: "2"}).ReadInstance(t.Context(), r, dir, spec); !errors.Is(err, model.ErrMalformed) || f.State != model.Invalid {
		t.Fatal(f, err)
	}
	if f, err := (Selection{Exact: "3"}).ReadInstance(t.Context(), r, dir, spec); err != nil || f.State != model.Absent {
		t.Fatal(f, err)
	}
}

func TestWalkExceptionDoesNotEstablishAnAbsentInstance(t *testing.T) {
	t.Parallel()
	r := dynamicReplay(t, dynIfName, map[model.Index]model.Value{
		"1": {Kind: model.Missing, BERType: 0x80},
		"2": {Kind: model.Octets, Bytes: []byte("eth2")},
	}, model.Complete)
	dir := schema.Catalog{}
	col, err := ReadColumn(t.Context(), r, dir, Column[string]{Symbol: dynIfName, Decode: Text})
	if !errors.Is(err, model.ErrNoSuchObject) || col.Completion != model.Partial || col.Data["1"].State != model.Unknown || col.Data["2"].Value != "eth2" {
		t.Fatal(col, err)
	}
	raw, err := ReadLeaf(t.Context(), r, dir, dynIfName, Selection{})
	if !errors.Is(err, model.ErrNoSuchObject) || raw.Completion != model.Partial || raw.Data["1"].State != model.Unknown || raw.Data["1"].Value.BERType != 0x80 {
		t.Fatal(raw, err)
	}
}
