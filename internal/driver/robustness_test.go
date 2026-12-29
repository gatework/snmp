package driver

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/gatework/snmp/internal/ports"
)

func TestReplayConcurrentReads(t *testing.T) {
	const col OID = "1.3.6"
	r, e := NewReplay([]VarBind{{OID: col + ".1", Value: Value{Kind: Octets, Bytes: []byte("X")}}}, map[OID]Completion{col: Complete}, time.Time{})
	if e != nil {
		t.Fatal(e)
	}
	var g sync.WaitGroup
	for range 16 {
		g.Go(func() {
			for range 25 {
				v, e := r.Read(t.Context(), col+".1")
				if e != nil || string(v.Bytes) != "X" {
					t.Error(v, e)
					return
				}
				v.Bytes[0] = 'Y'
			}
		})
	}
	g.Wait()
}
func TestDefensiveInputs(t *testing.T) {
	if _, e := New(nil); e == nil {
		t.Fatal("nil Reader")
	}
	a := Object{Symbol: "IF-MIB::ifName", OID: "1.3.6"}
	if _, e := NewRegistry(a, a); e == nil {
		t.Fatal("duplicate symbol")
	}
	for _, o := range []Object{{Symbol: "", OID: "1.3.6"}, {Symbol: "X", OID: "3.1"}} {
		if _, e := NewRegistry(o); e == nil {
			t.Fatal(o)
		}
	}
	for _, scopes := range []map[OID]Completion{{"bad": Complete}, {"1.3": 7}, {"1.3": Complete, ".1.3": Complete}} {
		if _, e := NewReplay(nil, scopes, time.Time{}); e == nil {
			t.Fatal(scopes)
		}
	}
	_, e := NewReplay([]VarBind{{OID: "1.3"}, {OID: ".1.3"}}, nil, time.Time{})
	if e == nil {
		t.Fatal("duplicate canonical OID")
	}
	if x, e := interfaceText(Value{Kind: Octets, Bytes: []byte("Gi\x001\n")}); e != nil || x != "Gi1" {
		t.Fatal(x, e)
	}
	if _, e := interfaceText(Value{Kind: Integer}); !errors.Is(e, ErrMalformed) {
		t.Fatal(e)
	}
	for _, h := range []Field[uint32]{{State: Absent}, {State: Unknown}, {State: Present, Value: 0}} {
		if ports.BitRate(Field[uint32]{State: Present, Value: ^uint32(0)}, h).State == Present {
			t.Fatal(h)
		}
	}
	if _, e := unsigned32(Value{Kind: Unsigned, Uint: 1 << 32}); e == nil {
		t.Fatal("uint32 overflow")
	}
	want := []Index{"2", "2.2", "2.10", "10", "10.1"}
	got := SortedIndices(map[Index]bool{"2.2": true, "2": true, "2.10": true, "10": true, "10.1": true})
	if !slices.Equal(want, got) {
		t.Fatal(got)
	}
}
func FuzzOID(f *testing.F) {
	for _, s := range []string{"", ".1.3.6.1", "1.3.001", "2.4294967295", "-1.2.3", "1.3..2", "0.0", "0.5.3"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		o, e := ParseOID(s)
		if e == nil {
			round, e := ParseOID(string(o))
			if e != nil || round != o || CompareArcs(string(o), string(o)) != 0 {
				t.Fatal(round, e)
			}
		}
		_, _ = ParseFDBIndex(Index(s))
		_, _ = ParseRemoteIndex(Index(s), false)
		_, _ = ParseRemoteIndex(Index(s), true)
	})
}
func BenchmarkSortedIndices(b *testing.B) {
	for _, n := range []int{100, 1000, 10000} {
		b.Run(fmt.Sprint(n), func(b *testing.B) {
			rows := make(map[Index]bool, n)
			for i := 1; i <= n; i++ {
				rows[Index(strconv.Itoa(i)+".12.10")] = true
			}
			b.ReportAllocs()
			for b.Loop() {
				if len(SortedIndices(rows)) != n {
					b.Fatal(n)
				}
			}
		})
	}
}

type inventoryFixture struct{ err error }

func (p inventoryFixture) Inventory(context.Context, Reader) (Inventory, error) {
	return Inventory{OS: "fixture"}, p.err
}
func TestProviderContract(t *testing.T) {
	at := time.Unix(1234, 0)
	replay, _ := NewReplay(nil, nil, at)
	device, _ := New(replay)
	if got, e := device.Inventory(t.Context(), nil); got.Completion != Unsupported || !errors.Is(e, ErrUnsupported) {
		t.Fatal(got, e)
	}
	for _, err := range []error{nil, ErrOfflineMiss} {
		sample, e := device.Inventory(t.Context(), inventoryFixture{err})
		if !errors.Is(e, err) || sample.Data.OS != "fixture" || sample.ObservedAt != at || (e == nil) != (sample.Completion == Complete) {
			t.Fatal(sample, e)
		}
	}
}
