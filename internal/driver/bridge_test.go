package driver

import (
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/gatework/snmp/internal/switching"
)

func TestForwarding(t *testing.T) {
	const f OID = "1.3.6.1.2.1.17.7.1.2.2.1.2"
	const status OID = "1.3.6.1.2.1.17.7.1.2.2.1.3"
	const b OID = "1.3.6.1.2.1.17.1.4.1.2"
	const v OID = "1.3.6.1.2.1.17.7.1.4.2.1.3"
	rec := []VarBind{
		{OID: f + ".7.0.1.2.3.4.5", Value: Value{Kind: Integer, Int: 3}},
		{OID: f + ".9.0.1.2.3.4.5", Value: Value{Kind: Integer, Int: 0}},
		{OID: b + ".3", Value: Value{Kind: Integer, Int: 42}},
		{OID: v + ".0.100", Value: Value{Kind: Unsigned, Uint: 7}},
		{OID: v + ".0.200", Value: Value{Kind: Unsigned, Uint: 7}},
	}
	scopes := map[OID]Completion{f: Complete, b: Complete, v: Complete, status: Complete, "1.3.6.1.2.1.17.4.3.1.2": Unsupported}
	run := func() (Sample[[]ForwardingEntry], error) {
		r, e := NewReplay(rec, scopes, time.Time{})
		if e != nil {
			t.Fatal(e)
		}
		c, _ := New(r)
		return c.Forwarding(t.Context())
	}
	got, e := run()
	if e != nil || got.Completion != Complete || len(got.Data) != 2 {
		t.Fatal(got, e)
	}
	x, y := got.Data[0], got.Data[1]
	if x.Interface.Value != 42 || x.Key.ID.State != Present || x.Key.ID.Value != 7 || !slices.Equal(x.VLANs.Values(), []VLANIndex{100, 200}) || y.Interface.State != Absent || y.Key.ID.Value != 9 || y.VLANs.Len() != 0 {
		t.Fatal(x, y)
	}
	scopes[v] = Partial
	got, e = run()
	if !errors.Is(e, ErrIncomplete) || got.Data[0].VLANs.Len() != 0 || got.Data[1].VLANs.Len() != 0 {
		t.Fatal(got, e)
	}
	scopes[v] = Complete
	rec[0].Value.Int = 8
	got, e = run()
	if !errors.Is(e, ErrIncomplete) || got.Data[0].Interface.State != Absent {
		t.Fatal(got, e)
	}
	rec[0].Value.Int = 65536
	got, e = run()
	if !errors.Is(e, ErrMalformed) || len(got.Data) != 1 {
		t.Fatal(got, e)
	}
	scopes[f] = Unsupported
	got, e = run()
	if !errors.Is(e, ErrUnsupported) || got.Completion != Unsupported {
		t.Fatal(got, e)
	}
}

func TestFDBStatusRequiresAnObservation(t *testing.T) {
	t.Parallel()
	const key Index = "12.0.17.34.51.68.85"
	for _, tc := range []struct {
		name     string
		status   uint64
		coverage Completion
		expected State
		issue    error
	}{
		{"other", 1, Complete, Present, nil},
		{"invalid-entry", 2, Complete, Present, nil},
		{"learned", 3, Complete, Present, nil},
		{"self", 4, Complete, Present, nil},
		{"management", 5, Complete, Present, nil},
		{"unknown-status", 9, Complete, Invalid, ErrMalformed},
		{"unsupported", 0, Unsupported, Unknown, nil},
		{"unpublished", 0, Complete, Absent, nil},
		{"partial", 3, Partial, Present, ErrIncomplete},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			records := []capRecord{{qBridgeFDB, key, capUint(7)}, {dot1dBasePortIfIndex, "7", capUint(44)}}
			if tc.status != 0 {
				records = append(records, capRecord{qBridgeStatus, key, capUint(tc.status)})
			}
			c := capClient(t, "", map[Symbol]Completion{qBridgeStatus: tc.coverage}, records...)
			c.scope = "context-4"
			got, err := c.Forwarding(t.Context())
			if !errors.Is(err, tc.issue) || len(got.Data) != 1 || got.Data[0].Scope != c.scope || got.Data[0].Status.State != tc.expected || uint64(got.Data[0].Status.Value) != tc.status {
				t.Fatalf("expected status %d (%v), issue %v, got %+v %v", tc.status, tc.expected, tc.issue, got, err)
			}
		})
	}
}

func TestOldBridgeStatusAndNoPort(t *testing.T) {
	t.Parallel()
	const key Index = "0.17.34.51.68.85"
	c := capClient(t, "", nil, capRecord{bridgeFDB, key, capUint(0)}, capRecord{bridgeStatus, key, capUint(5)})
	got, err := c.Forwarding(t.Context())
	if err != nil || len(got.Data) != 1 {
		t.Fatal(got, err)
	}
	row := got.Data[0]
	if row.Status.Value != switching.FDBManagement || row.Status.State != Present || row.Interface.State != Absent || row.Key.ID.State != Absent {
		t.Fatalf("wrong zero-port observation: %+v", row)
	}
}

func TestFDBUnrecordedStatusIsNotAnAbsence(t *testing.T) {
	t.Parallel()
	c := observedClient(t, []VarBind{
		{OID: "1.3.6.1.2.1.17.7.1.2.2.1.2.7.0.17.34.51.68.85", Value: capUint(0)},
	}, map[OID]Completion{"1.3.6.1.2.1.17.7.1.2.2.1.2": Complete, "1.3.6.1.2.1.17.1.4.1.2": Complete, "1.3.6.1.2.1.17.7.1.4.2.1.3": Complete})
	got, err := c.Forwarding(t.Context())
	if !errors.Is(err, ErrOfflineMiss) || got.Completion != Partial || len(got.Data) != 1 || got.Data[0].Status.State != Unknown {
		t.Fatal(got, err)
	}
}
