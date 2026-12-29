package driver

import (
	"context"
	"errors"
	"testing"
)

// Reject widened reads even when the unwanted table would be empty.
type singlePortReader struct{ calls map[OID]int }

func (r singlePortReader) Read(_ context.Context, o OID) (Value, error) {
	r.calls[o]++
	if o == "1.3.6.1.2.1.2.2.1.1.7" {
		return capUint(7), nil
	}
	if o == "1.3.6.1.2.1.31.1.1.1.6.7" {
		return capUint(0), nil
	}
	return Value{Kind: Missing}, ErrMissing
}
func (singlePortReader) Walk(context.Context, OID, func(Index, Value) error) (Observation, error) {
	return Observation{Completion: Partial}, ErrMalformed
}

func TestSelectedCountersReadOnlyRequestedInstances(t *testing.T) {
	t.Parallel()
	r := singlePortReader{calls: make(map[OID]int)}
	c, err := New(r)
	if err != nil {
		t.Fatal(err)
	}
	got, err := c.Counters(t.Context(), 7, 7)
	if err != nil || len(got.Data) != 1 || got.Data[0].In.Octets.State != Present || got.Data[0].In.Octets.Value.Width != 64 {
		t.Fatal(got, err)
	}
	for k, n := range r.calls {
		if n != 1 || k[len(k)-2:] != ".7" {
			t.Fatal(k, n)
		}
	}
	if r.calls["1.3.6.1.2.1.2.2.1.10.7"] != 0 {
		t.Fatal("unexpected 32-bit fallback")
	}
}

func TestCounterWireConsistency(t *testing.T) {
	t.Parallel()
	c := capClient(t, "", nil, capRecord{ifIndex, "7", capUint(7)}, capRecord{ifHCInOctets, "7", Value{Kind: Unsigned, BERType: 0x41, Uint: 9}}, capRecord{ifInOctets, "7", capUint(3)})
	for _, ids := range [][]IfIndex{nil, {7}} {
		got, err := c.Counters(t.Context(), ids...)
		if !errors.Is(err, ErrMalformed) || len(got.Data) != 1 || got.Data[0].In.Octets.State != Invalid {
			t.Fatal("accepted Counter32 as Counter64", got, err)
		}
	}
}
