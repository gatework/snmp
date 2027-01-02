package snmp_test

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/gatework/snmp"
)

type projectionSpy struct {
	*snmp.Replay
	gets, walks []snmp.OID
}

func (r *projectionSpy) Read(ctx context.Context, oid snmp.OID) (snmp.Value, error) {
	r.gets = append(r.gets, oid)
	return r.Replay.Read(ctx, oid)
}

func (r *projectionSpy) Walk(ctx context.Context, oid snmp.OID, yield func(snmp.Index, snmp.Value) error) (snmp.Observation, error) {
	r.walks = append(r.walks, oid)
	return r.Replay.Walk(ctx, oid, yield)
}

const (
	entityEntry snmp.OID = "1.3.6.1.2.1.47.1.1.1.1"
	entityAlias snmp.OID = "1.3.6.1.2.1.47.1.3.2.1.2"
	authState   snmp.OID = "1.0.8802.1.1.1.1.2.1.1.1"
)

func exactFixture(t *testing.T, aliases snmp.Completion) (*snmp.Device, *projectionSpy) {
	t.Helper()
	replay, err := snmp.NewReplay([]snmp.VarBind{
		{OID: entityEntry + ".5.2", Value: snmp.Value{Kind: snmp.Integer, Int: 3, BERType: 2}},
		{OID: entityEntry + ".11.2", Value: snmp.Value{Kind: snmp.Octets, Bytes: []byte("R\t2"), BERType: 4}},
		{OID: entityEntry + ".5.4", Value: snmp.Value{Kind: snmp.Missing, BERType: 0x81}},
		{OID: entityEntry + ".5.5", Value: snmp.Value{Kind: snmp.Integer, Int: 1000, BERType: 2}},
		{OID: entityAlias + ".2.0", Value: snmp.Value{Kind: snmp.ObjectID, OID: "1.3.6.1.2.1.2.2.1.1.12", BERType: 6}},
		{OID: entityAlias + ".3.1", Value: snmp.Value{Kind: snmp.Integer, Int: 9}},
		{OID: authState + ".7", Value: snmp.Value{Kind: snmp.Integer, Int: 5, BERType: 2}},
		{OID: authState + ".8", Value: snmp.Value{Kind: snmp.Integer, Int: 100, BERType: 2}},
	}, map[snmp.OID]snmp.Completion{entityEntry: snmp.Complete, entityAlias + ".2": aliases}, time.Unix(41, 0))
	if err != nil {
		t.Fatal(err)
	}
	reader := &projectionSpy{Replay: replay}
	return openClient(t, reader).Device(), reader
}

func TestMethodExactProjection(t *testing.T) {
	t.Parallel()
	d, r := exactFixture(t, snmp.Complete)
	q := snmp.CollectionQuery{Methods: []snmp.MethodQuery{
		{Name: "chassis.serial", Exact: "2"},
		{Name: "access.authenticator_state", Exact: "7"},
		{Name: "chassis.serial", Exact: "4"},
	}}
	out, err := d.Collect(t.Context(), q)
	if err != nil {
		t.Fatal(err)
	}
	want := []snmp.OID{entityEntry + ".5.2", entityEntry + ".11.2", authState + ".7", entityEntry + ".5.4"}
	if !slices.Equal(r.gets, want) || len(r.walks) != 0 {
		t.Fatal(r.gets, r.walks)
	}
	results := slices.Collect(out.MethodResults())
	for i, result := range results {
		if len(result.Sample.Data) != 1 || result.Sample.Completion != snmp.Complete || result.Sample.ObservedAt.Unix() != 41 ||
			len(result.Attempts) != []int{3, 2, 2}[i] || result.Attempts[0].Exact != q.Methods[i].Exact || result.Attempts[len(result.Attempts)-1].Algorithm != q.Methods[i].Name {
			t.Fatal(result)
		}
	}
	serial, auth := results[0].Sample.Data[0], results[1].Sample.Data[0]
	if string(serial.Raw.Value.Bytes) != "R\t2" || string(serial.Value.Value.Bytes) != "R 2" || serial.Raw.Value.BERType != 4 ||
		len(serial.Inputs) != 1 || serial.Inputs[0].Raw.Value.Int != 3 || auth.Value.Value.Uint != 5 || auth.Raw.Value.Int != 5 ||
		!results[2].Attempts[0].NoSuchInstance || results[2].Sample.Data[0].Value.State != snmp.Absent {
		t.Fatal(results)
	}
}

func TestChassisGetInstance(t *testing.T) {
	t.Parallel()
	for _, coverage := range []snmp.Completion{snmp.Complete, snmp.Partial} {
		d, r := exactFixture(t, coverage)
		for _, id := range []snmp.EntityID{0, 1 << 31} {
			if _, err := d.Chassis().Get(t.Context(), id); !errors.Is(err, snmp.ErrMalformed) {
				t.Fatal(err)
			}
		}
		if len(r.gets)+len(r.walks) != 0 {
			t.Fatal(r)
		}
		s, err := d.Chassis().Get(t.Context(), 2)
		if s.Completion != coverage || coverage == snmp.Complete && err != nil || coverage == snmp.Partial && !errors.Is(err, snmp.ErrIncomplete) ||
			len(r.gets) != 11 || !slices.Equal(r.walks, []snmp.OID{entityAlias + ".2"}) || s.Data.ID != 2 ||
			s.Data.Serial.Value != "R 2" || s.Data.Parent.State != snmp.Absent || !slices.Equal(s.Data.Aliases, []snmp.EntityAlias{{Interface: 12}}) {
			t.Fatal(s, err, r)
		}
		if _, err = d.Chassis().Get(t.Context(), 4); !errors.Is(err, snmp.ErrMissing) || len(r.gets) != 12 || len(r.walks) != 1 {
			t.Fatal(err, r)
		}
		bad, err := d.Chassis().Get(t.Context(), 5)
		if !errors.Is(err, snmp.ErrMalformed) || bad.Completion != snmp.Partial || bad.Data.Class.State != snmp.Invalid || len(r.gets) != 13 || len(r.walks) != 1 {
			t.Fatal(bad, err, r)
		}
	}
}

func TestMethodCompositeFallback(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		a, b snmp.Symbol
	}{
		{"topology.neighbors", "LLDP-MIB::lldpRemChassisId", "LLDP-V2-MIB::lldpV2RemChassisId"},
		{"switching.forwarding", "Q-BRIDGE-MIB::dot1qTpFdbPort", "BRIDGE-MIB::dot1dTpFdbPort"},
	} {
		catalog := snmp.DefaultCatalog()
		a, err := catalog.Resolve(tc.a)
		if err != nil {
			t.Fatal(err)
		}
		b, err := catalog.Resolve(tc.b)
		if err != nil {
			t.Fatal(err)
		}
		for _, status := range []snmp.Completion{snmp.Complete, snmp.Unsupported, snmp.Partial} {
			r, err := snmp.NewReplay(nil, map[snmp.OID]snmp.Completion{a: status, b: snmp.Complete}, time.Unix(5, 0))
			if err != nil {
				t.Fatal(err)
			}
			s, e := openClient(t, r).Device().Collect(t.Context(), snmp.CollectionQuery{Methods: []snmp.MethodQuery{{Name: tc.name}}})
			result := slices.Collect(s.MethodResults())[0]
			steps := result.Attempts
			if len(steps) < 2 || steps[0].Symbol != tc.a || steps[0].Completion != status || steps[len(steps)-1].Algorithm != tc.name {
				t.Fatal(steps)
			}
			if status == snmp.Partial {
				if !errors.Is(e, snmp.ErrIncomplete) || len(steps) != 2 || steps[0].Fallback != "" {
					t.Fatal(steps, e)
				}
				continue
			}
			reason := "empty"
			if status == snmp.Unsupported {
				reason = "unsupported"
			}
			if e != nil || len(steps) != 3 || steps[0].Fallback != reason || steps[1].Symbol != tc.b || steps[1].Fallback != "" || !result.Conclusive() {
				t.Fatal(steps, e)
			}
		}
	}
}

func TestDynamicEnumEvidence(t *testing.T) {
	t.Parallel()
	const state snmp.OID = "1.3.6.1.2.1.14.10.1.6"
	const symbol = "OSPF-MIB::ospfNbrState"
	r, err := snmp.NewReplay([]snmp.VarBind{
		{OID: state + ".192.0.2.1.0", Value: snmp.Value{Kind: snmp.Integer, BERType: 2, Int: 257}},
		{OID: state + ".192.0.2.2.0", Value: snmp.Value{Kind: snmp.Unsigned, Uint: 4}},
		{OID: state + ".192.0.2.3.0", Value: snmp.Value{Kind: snmp.Unsigned, Uint: 0}},
	}, map[snmp.OID]snmp.Completion{state: snmp.Complete}, time.Unix(5, 0))
	if err != nil {
		t.Fatal(err)
	}
	d := openClient(t, r).Device()
	exact := snmp.MethodQuery{Name: symbol, Exact: "192.0.2.1.0"}
	m, err := d.Methods().Bind(exact)
	if err != nil {
		t.Fatal(err)
	}
	check, err := m.Check(t.Context())
	if !errors.Is(err, snmp.ErrMalformed) || check.Observed || check.Completion != snmp.Partial {
		t.Fatal(check, err)
	}
	s, err := d.Collect(t.Context(), snmp.CollectionQuery{Methods: []snmp.MethodQuery{exact, {Name: symbol}}})
	if !errors.Is(err, snmp.ErrMalformed) {
		t.Fatal(err)
	}
	for result := range s.MethodResults() {
		wantRows, wantPresent := 3, 1
		if result.Query.Exact != "" {
			wantRows, wantPresent = 1, 0
		}
		if result.Conclusive() || result.PresentCount() != wantPresent || result.Sample.Completion != snmp.Partial || len(result.Sample.Data) != wantRows {
			t.Fatal(result)
		}
		rows := result.Sample.Data
		if rows[0].Raw.Value.BERType != 2 || rows[0].Raw.Value.Int != 257 || rows[0].Value.State != snmp.Invalid {
			t.Fatal(rows)
		}
		if len(rows) > 1 && (rows[1].Value.Value.Int != 4 || rows[1].Raw.Value.Uint != 4 || rows[2].Value.State != snmp.Invalid) {
			t.Fatal(rows)
		}
	}
}

func TestExactProjectionFailedPrimary(t *testing.T) {
	t.Parallel()
	d, r := exactFixture(t, snmp.Complete)
	s, err := d.Collect(t.Context(), snmp.CollectionQuery{Methods: []snmp.MethodQuery{
		{Name: "chassis.serial", Exact: "5"},
		{Name: "access.authenticator_state", Exact: "8"},
		{Name: "access.authenticator_state", Exact: "10"},
	}})
	if !errors.Is(err, snmp.ErrMalformed) || !errors.Is(err, snmp.ErrOfflineMiss) ||
		!slices.Equal(r.gets, []snmp.OID{entityEntry + ".5.5", authState + ".8", authState + ".10"}) || len(r.walks) != 0 {
		t.Fatal(r, err)
	}
	for result := range s.MethodResults() {
		if result.Conclusive() || result.PresentCount() != 0 || len(result.Attempts) != 2 || result.Attempts[0].Fallback != "" {
			t.Fatal(result)
		}
		if result.Query.Exact == "10" {
			if !errors.Is(result.Err, snmp.ErrOfflineMiss) || len(result.Sample.Data) != 0 {
				t.Fatal(result)
			}
			continue
		}
		if result.Sample.Completion != snmp.Partial || len(result.Sample.Data) != 1 || result.Sample.Data[0].Value.State != snmp.Invalid {
			t.Fatal(result)
		}
	}
}
