package driver

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/gatework/snmp/internal/query"
)

func TestOID(t *testing.T) {
	o, e := ParseOID(".1.03.6")
	if e != nil || o != "1.3.6" {
		t.Fatalf("%s %v", o, e)
	}
	for _, s := range []string{"", "1.40", "3.1", "1.3.-1", "1.3.4294967296", "1.3..1", "1.3.+2"} {
		if _, e := ParseOID(s); e == nil {
			t.Fatalf("accepted %s", s)
		}
	}
	if _, e := OID("1.3.60.1").IndexUnder("1.3.6"); e == nil {
		t.Fatal("false prefix")
	}
}
func TestReplayAndColumn(t *testing.T) {
	reg, e := NewRegistry(Object{Symbol: "IF-MIB::ifName", OID: "1.3.6.1.2.1.31.1.1.1.1"})
	if e != nil {
		t.Fatal(e)
	}
	records := []VarBind{
		{OID: "1.3.6.1.2.1.31.1.1.1.1.10", Value: Value{Kind: Octets, Bytes: []byte("eth10")}},
		{OID: "1.3.6.1.2.1.31.1.1.1.1.2", Value: Value{Kind: Octets, Bytes: []byte("eth2")}},
	}
	r, e := NewReplay(records, map[OID]Completion{"1.3.6.1.2.1.31.1.1.1.1": Complete}, time.Unix(1, 0))
	if e != nil {
		t.Fatal(e)
	}
	records[0].Value.Bytes[0] = 'X'
	result, e := query.ReadColumn(context.Background(), r, reg, query.Column[string]{Symbol: "IF-MIB::ifName", Decode: Text})
	if e != nil {
		t.Fatal(e)
	}
	if !reflect.DeepEqual(SortedIndices(result.Data), []Index{"2", "10"}) || result.Data["10"].Value != "eth10" {
		t.Fatal(result)
	}
}
func TestPartial(t *testing.T) {
	reg, _ := NewRegistry(Object{Symbol: "Example::column", OID: "1.3.6"})
	r, _ := NewReplay([]VarBind{{OID: "1.3.6.1", Value: Value{Kind: Unsigned, Uint: 0}}}, map[OID]Completion{"1.3.6": Partial}, time.Time{})
	x, e := query.ReadColumn(context.Background(), r, reg, query.Column[uint64]{Symbol: "Example::column", Decode: Uint64})
	if !errors.Is(e, ErrIncomplete) || x.Data["1"].State != Present || x.Data["1"].Value != 0 {
		t.Fatal(x, e)
	}
}
func TestCounter(t *testing.T) {
	n, e := Uint64(Value{Kind: Unsigned, Uint: ^uint64(0)})
	if e != nil || n != ^uint64(0) {
		t.Fatal(n, e)
	}
	if _, e = Uint64(Value{Kind: Integer, Int: -1}); e == nil {
		t.Fatal("negative")
	}
}
func TestCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r, _ := NewReplay(nil, nil, time.Time{})
	if _, e := r.Read(ctx, "1.3.6"); !errors.Is(e, context.Canceled) {
		t.Fatal(e)
	}
}

func TestCoverageAndMissing(t *testing.T) {
	reg, _ := NewRegistry(Object{Symbol: "X::scalar", OID: "1.3.6.0"}, Object{Symbol: "X::other", OID: "1.3.7"})
	r, _ := NewReplay([]VarBind{{OID: "1.3.6.0", Value: Value{Kind: Missing}}}, nil, time.Time{})
	f, e := query.Get(context.Background(), r, reg, query.Scalar[string]{Symbol: "X::scalar", Decode: Text})
	if e != nil || f.State != Absent {
		t.Fatal(f, e)
	}
	f, e = query.Get(context.Background(), r, reg, query.Scalar[string]{Symbol: "X::other", Decode: Text})
	if !errors.Is(e, ErrOfflineMiss) || f.State != Unknown {
		t.Fatal(f, e)
	}
	col, e := query.ReadColumn(context.Background(), r, reg, query.Column[string]{Symbol: "X::other", Decode: Text})
	if !errors.Is(e, ErrIncomplete) || col.Completion != Unverified {
		t.Fatal(col, e)
	}
}
