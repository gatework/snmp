package snmp_test

import (
	"context"
	"errors"
	"math"
	"net/netip"
	"strconv"
	"testing"
	"time"

	"github.com/gatework/snmp"
)

const (
	ospfEntry   snmp.OID = "1.3.6.1.2.1.14.10.1"
	ospfv3Entry snmp.OID = "1.3.6.1.2.1.191.1.9.1"
)

func ospfInteger(oid snmp.OID, n int64) snmp.VarBind {
	return snmp.VarBind{OID: oid, Value: snmp.Value{Kind: snmp.Integer, Int: n, BERType: 0x02}}
}

func ospfUnsigned(oid snmp.OID, tag uint8, n uint64) snmp.VarBind {
	return snmp.VarBind{OID: oid, Value: snmp.Value{Kind: snmp.Unsigned, BERType: tag, Uint: n}}
}

func ospfv3IP(key snmp.OID, addr string) snmp.VarBind {
	return snmp.VarBind{OID: ospfv3Entry + ".5." + key, Value: snmp.Value{Kind: snmp.Octets, BERType: 0x04, Bytes: netip.MustParseAddr(addr).AsSlice()}}
}

func ospfClient(t *testing.T, coverage map[snmp.OID]snmp.Completion, rows ...snmp.VarBind) *snmp.Client {
	t.Helper()
	replay, err := snmp.NewReplay(rows, coverage, time.Unix(101, 0))
	if err != nil {
		t.Fatal(err)
	}
	client, err := snmp.New(replay)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := client.Close(); err != nil {
			t.Error(err)
		}
	})
	return client
}

func TestOSPFNeighbors(t *testing.T) {
	t.Parallel()
	const key = ".192.0.2.5.0"
	routerID := netip.MustParseAddr("198.51.100.9")
	client := ospfClient(t, map[snmp.OID]snmp.Completion{ospfEntry: snmp.Complete},
		ospfInteger(ospfEntry+".6.192.0.2.5.10", 8),
		ospfInteger(ospfEntry+".6.192.0.2.5.2", 1),
		ospfInteger(ospfEntry+".6"+key, 4),
		snmp.VarBind{OID: ospfEntry + ".3" + key, Value: snmp.Value{Kind: snmp.Address, BERType: 0x40, Bytes: routerID.AsSlice()}},
		ospfInteger(ospfEntry+".5"+key, 0),
		ospfUnsigned(ospfEntry+".7"+key, 0x41, math.MaxUint32),
		ospfUnsigned(ospfEntry+".8"+key, 0x42, 0),
		ospfInteger(ospfEntry+".5.192.0.2.6.0", 3))
	s, err := client.Device().Routing().OSPFNeighbors(t.Context())
	if err != nil || s.Completion != snmp.Complete || len(s.Data) != 3 || s.ObservedAt.Unix() != 101 {
		t.Fatal(s, err)
	}
	n := s.Data[0]
	if n.Index != "192.0.2.5.0" || n.Source != "OSPF-MIB::ospfNbrState" || n.Address != netip.MustParseAddr("192.0.2.5") ||
		n.AddressLessIndex != 0 || n.RouterID.Value != routerID || n.State.Value != snmp.OSPFTwoWay || n.Priority.State != snmp.Present ||
		n.Priority.Value != 0 || n.Events.Value != math.MaxUint32 || n.RetransmitQueueLength.State != snmp.Present || n.RetransmitQueueLength.Value != 0 {
		t.Fatal(n)
	}
	if s.Data[1].AddressLessIndex != 2 || s.Data[1].State.Value != snmp.OSPFDown || s.Data[1].RouterID.State != snmp.Absent ||
		s.Data[2].AddressLessIndex != 10 || s.Data[2].State.Value != snmp.OSPFFull {
		t.Fatal(s.Data)
	}
}

func TestOSPFStates(t *testing.T) {
	t.Parallel()
	states := []snmp.OSPFState{snmp.OSPFDown, snmp.OSPFAttempt, snmp.OSPFInit, snmp.OSPFTwoWay,
		snmp.OSPFExchangeStart, snmp.OSPFExchange, snmp.OSPFLoading, snmp.OSPFFull}
	dir := snmp.DefaultCatalog()
	for _, symbol := range []snmp.Symbol{"OSPF-MIB::ospfNbrState", "OSPFV3-MIB::ospfv3NbrState"} {
		o, ok := dir.Lookup(symbol)
		if !ok || len(o.Enums) != len(states) {
			t.Fatal(symbol, o.Enums)
		}
		for _, state := range states {
			if o.Enums[state.String()] != int64(state) {
				t.Errorf("%s: %d = %s", symbol, state, state)
			}
		}
	}
}

func TestOSPFv3Neighbors(t *testing.T) {
	t.Parallel()
	const key = "2147483647.255.4294967295"
	const neighbor = "fe80::1"
	replay, err := snmp.NewReplay([]snmp.VarBind{
		ospfInteger(ospfv3Entry+".8."+key, 5), ospfInteger(ospfv3Entry+".4."+key, 2), ospfv3IP(key, neighbor),
		ospfInteger(ospfv3Entry+".7."+key, 255), ospfUnsigned(ospfv3Entry+".9."+key, 0x41, 7), ospfUnsigned(ospfv3Entry+".10."+key, 0x42, 3),
		ospfInteger(ospfv3Entry+".8.1.0.1", 3), ospfInteger(ospfv3Entry+".4.1.0.1", 2), ospfv3IP("1.0.1", neighbor),
	}, map[snmp.OID]snmp.Completion{ospfv3Entry: snmp.Complete}, time.Unix(111, 0))
	if err != nil {
		t.Fatal(err)
	}
	scope := snmp.Scope{Kind: snmp.VRFScope, Name: "red"}
	c, err := snmp.New(replay, snmp.WithReplayScopes(map[snmp.Scope]*snmp.Replay{scope: replay}))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	err = c.Device().InScope(t.Context(), scope, func(view *snmp.Device) error {
		s, err := view.Routing().OSPFv3Neighbors(t.Context())
		if err != nil || len(s.Data) != 2 || s.Completion != snmp.Complete || s.ObservedAt.Unix() != 111 {
			t.Fatal(s, err)
		}
		first, last := s.Data[0], s.Data[1]
		if first.InstanceID != 0 || first.Interface != 1 || first.RouterID != 1 || first.Address.Value != last.Address.Value ||
			last.Interface != math.MaxInt32 || last.InstanceID != 255 || last.RouterID != math.MaxUint32 ||
			last.Index != key || last.Scope != "red" || last.Source != "OSPFV3-MIB::ospfv3NbrState" ||
			last.State.Value != snmp.OSPFExchangeStart || last.Address.State != snmp.Present || last.Address.Value.String() != neighbor ||
			last.Priority.Value != 255 || last.Events.Value != 7 || last.RetransmitQueueLength.Value != 3 {
			t.Fatal(s.Data)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestOSPFMalformedObservations(t *testing.T) {
	t.Parallel()
	const k = ".192.0.2.1.1"
	c := ospfClient(t, map[snmp.OID]snmp.Completion{ospfEntry: snmp.Complete},
		ospfInteger(ospfEntry+".6"+k, 257),
		ospfInteger(ospfEntry+".6.192.0.2.2.2147483647", 8),
		ospfInteger(ospfEntry+".6.192.0.2.3.2147483648", 7),
		ospfInteger(ospfEntry+".6.192.0.2.256.0", 4),
		ospfInteger(ospfEntry+".6.192.0.2.4", 4),
		ospfInteger(ospfEntry+".5"+k, 256),
		snmp.VarBind{OID: ospfEntry + ".3" + k, Value: snmp.Value{Kind: snmp.Address, Bytes: make([]byte, 16)}},
		ospfUnsigned(ospfEntry+".7"+k, 0x42, 7),
		ospfUnsigned(ospfEntry+".8"+k, 0x41, 1))
	s, err := c.Device().Routing().OSPFNeighbors(t.Context())
	if !errors.Is(err, snmp.ErrMalformed) || !errors.Is(err, snmp.ErrIncomplete) || s.Completion != snmp.Partial || len(s.Data) != 2 {
		t.Fatal(s, err)
	}
	bad := s.Data[0]
	if bad.State.State != snmp.Invalid || bad.Priority.State != snmp.Invalid || bad.Events.State != snmp.Invalid ||
		bad.RetransmitQueueLength.State != snmp.Invalid || bad.RouterID.State != snmp.Invalid || s.Data[1].State.Value != snmp.OSPFFull {
		t.Fatal(s.Data)
	}
}

func TestOSPFv3RejectsInvalidIndexesAndAddressPairs(t *testing.T) {
	t.Parallel()
	var rows []snmp.VarBind
	for _, k := range []string{"0.0.1", "1.0.0", "1.256.1", "2147483648.1.1", "1.0", "2.0.1.1"} {
		rows = append(rows, ospfInteger(ospfv3Entry+".8."+snmp.OID(k), 8))
	}
	for i, family := range []int64{1, 4, 2, -1, 2} {
		k := snmp.OID("3.0." + strconv.Itoa(i+1))
		rows = append(rows, ospfInteger(ospfv3Entry+".8."+k, 7))
		if family >= 0 {
			rows = append(rows, ospfInteger(ospfv3Entry+".4."+k, family))
		}
		ip := "fe80::1"
		if i == 2 {
			ip = "192.0.2.1"
		}
		rows = append(rows, ospfv3IP(k, ip))
	}
	c := ospfClient(t, map[snmp.OID]snmp.Completion{ospfv3Entry: snmp.Complete}, rows...)
	s, err := c.Device().Routing().OSPFv3Neighbors(t.Context())
	if !errors.Is(err, snmp.ErrMalformed) || !errors.Is(err, snmp.ErrIncomplete) || s.Completion != snmp.Partial || len(s.Data) != 5 {
		t.Fatal(s, err)
	}
	for i, n := range s.Data {
		if n.State.Value != snmp.OSPFLoading || i < 4 && n.Address.State != snmp.Invalid || i == 4 && n.Address.State != snmp.Present {
			t.Fatal(n)
		}
	}
}

func TestOSPFCoverage(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		status snmp.Completion
		err    error
	}{
		{snmp.Complete, nil},
		{snmp.Unsupported, snmp.ErrUnsupported},
		{snmp.Unverified, snmp.ErrOfflineMiss},
		{snmp.Partial, snmp.ErrIncomplete},
	} {
		c := ospfClient(t, map[snmp.OID]snmp.Completion{ospfEntry + ".6": tc.status, ospfv3Entry + ".8": tc.status})
		r := c.Device().Routing()
		v2, e2 := r.OSPFNeighbors(t.Context())
		v3, e3 := r.OSPFv3Neighbors(t.Context())
		if v2.Completion != tc.status || v3.Completion != tc.status || !errors.Is(e2, tc.err) || !errors.Is(e3, tc.err) ||
			len(v2.Data) != 0 || len(v3.Data) != 0 {
			t.Fatal(tc.status, v2, e2, v3, e3)
		}
	}
	c := ospfClient(t, map[snmp.OID]snmp.Completion{
		ospfEntry: snmp.Unsupported, ospfEntry + ".6": snmp.Partial,
		ospfv3Entry: snmp.Unsupported, ospfv3Entry + ".8": snmp.Complete, ospfv3Entry + ".5": snmp.Complete, ospfv3Entry + ".9": snmp.Partial,
	}, ospfInteger(ospfEntry+".6.192.0.2.1.0", 6), ospfInteger(ospfv3Entry+".8.1.0.1", 7), ospfv3IP("1.0.1", "fe80::1"))
	r := c.Device().Routing()
	v2, err := r.OSPFNeighbors(t.Context())
	if !errors.Is(err, snmp.ErrIncomplete) || v2.Completion != snmp.Partial || len(v2.Data) != 1 || v2.Data[0].State.Value != snmp.OSPFExchange || v2.Data[0].Priority.State != snmp.Unknown {
		t.Fatal(v2, err)
	}
	v3, err := r.OSPFv3Neighbors(t.Context())
	if !errors.Is(err, snmp.ErrIncomplete) || v3.Completion != snmp.Partial || len(v3.Data) != 1 || v3.Data[0].Address.State != snmp.Unknown || v3.Data[0].Events.State != snmp.Unknown {
		t.Fatal(v3, err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := r.OSPFNeighbors(ctx); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := r.OSPFv3Neighbors(t.Context()); !errors.Is(err, snmp.ErrClosed) {
		t.Fatal(err)
	}
}

type ospfReads struct {
	*snmp.Replay
	budgets, gets, walks int
}

func (r *ospfReads) WithBudget(ctx context.Context) context.Context {
	r.budgets++
	return ctx
}

func (r *ospfReads) Read(ctx context.Context, oid snmp.OID) (snmp.Value, error) {
	r.gets++
	return r.Replay.Read(ctx, oid)
}

func (r *ospfReads) Walk(ctx context.Context, root snmp.OID, yield func(snmp.Index, snmp.Value) error) (snmp.Observation, error) {
	r.walks++
	return r.Replay.Walk(ctx, root, yield)
}

func TestOSPFObservationBudget(t *testing.T) {
	t.Parallel()
	replay, err := snmp.NewReplay([]snmp.VarBind{
		ospfInteger(ospfEntry+".6.192.0.2.1.0", 8),
		ospfInteger(ospfv3Entry+".8.1.0.1", 8),
	}, map[snmp.OID]snmp.Completion{
		ospfEntry: snmp.Unsupported, ospfEntry + ".6": snmp.Complete,
		ospfv3Entry: snmp.Unsupported, ospfv3Entry + ".8": snmp.Complete,
	}, time.Unix(1, 0))
	if err != nil {
		t.Fatal(err)
	}
	reader := &ospfReads{Replay: replay}
	c, err := snmp.New(reader)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	r := c.Device().Routing()
	v2, err := r.OSPFNeighbors(t.Context())
	if err != nil || v2.Completion != snmp.Complete || len(v2.Data) != 1 || v2.Data[0].RouterID.State != snmp.Unknown ||
		reader.gets != 0 || reader.walks != 5 || reader.budgets != 1 {
		t.Fatal(v2, reader, err)
	}
	v3, err := r.OSPFv3Neighbors(t.Context())
	if err != nil || v3.Completion != snmp.Complete || len(v3.Data) != 1 || v3.Data[0].Address.State != snmp.Unknown ||
		reader.gets != 0 || reader.walks != 11 || reader.budgets != 2 {
		t.Fatal(v3, reader, err)
	}
}
