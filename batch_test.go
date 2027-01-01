package snmp_test

import (
	"context"
	"errors"
	"slices"
	"strconv"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/gosnmp/gosnmp"

	"github.com/gatework/snmp"
)

const batchNameOID = "1.3.6.1.2.1.1.5.0"

func batchQuery() snmp.CollectionQuery {
	return snmp.CollectionQuery{Methods: []snmp.MethodQuery{{Name: "SNMPv2-MIB::sysName"}}}
}

type batchReader func(context.Context, snmp.OID) (snmp.Value, error)

func (r batchReader) Read(ctx context.Context, oid snmp.OID) (snmp.Value, error) {
	return r(ctx, oid)
}

func (r batchReader) Walk(context.Context, snmp.OID, func(snmp.Index, snmp.Value) error) (snmp.Observation, error) {
	panic("unexpected walk")
}

func batchClient(id string) (*snmp.Client, error) {
	return snmp.New(batchReader(func(_ context.Context, oid snmp.OID) (snmp.Value, error) {
		if oid != batchNameOID {
			return snmp.Value{}, snmp.ErrOfflineMiss
		}
		return octets(id), nil
	}), snmp.WithDeviceID(id))
}

func TestBatchPreflight(t *testing.T) {
	t.Parallel()
	b := snmp.BatchCollector{Dial: func(context.Context, string) (*snmp.Client, error) {
		panic("dial during preflight")
	}}
	consume := func(context.Context, snmp.DeviceResult) error { panic("consume during preflight") }
	badTimeout, badParallel := b, b
	badTimeout.Timeout = -1
	badParallel.Parallelism = -1
	ids := []string{"a"}
	for _, tc := range []struct {
		collector snmp.BatchCollector
		ids       []string
		q         snmp.CollectionQuery
	}{
		{snmp.BatchCollector{}, ids, batchQuery()},
		{badTimeout, ids, batchQuery()},
		{badParallel, ids, batchQuery()},
		{b, nil, batchQuery()},
		{b, []string{"a", "b", "a"}, batchQuery()},
		{b, []string{"a", " "}, batchQuery()},
		{b, ids, snmp.CollectionQuery{}},
		{b, ids, snmp.CollectionQuery{Methods: []snmp.MethodQuery{{Name: "x", Prefix: "1", Exact: "1"}}}},
		{b, ids, snmp.CollectionQuery{Methods: batchQuery().Methods, Scopes: []snmp.Scope{{}}}},
	} {
		report, err := tc.collector.Collect(t.Context(), tc.ids, tc.q, consume)
		if !errors.Is(err, snmp.ErrMalformed) || len(report.Receipts) != 0 {
			t.Fatalf("invalid input accepted: %+v %v", report, err)
		}
	}
	if _, err := b.Collect(t.Context(), ids, batchQuery(), nil); !errors.Is(err, snmp.ErrMalformed) {
		t.Fatal("nil consumer", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	report, err := b.Collect(ctx, ids, batchQuery(), consume)
	if !errors.Is(err, context.Canceled) || report.NotStarted != 1 || report.Delivered != 0 {
		t.Fatal(report, err)
	}
}

func TestBatchCompletionOrderAndBackpressure(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ids := []string{"wait", "ready", "later"}
		q := batchQuery()
		started := atomic.Int32{}
		release := make(chan struct{})
		var ready *snmp.Client
		b := snmp.BatchCollector{Parallelism: 2, Dial: func(ctx context.Context, id string) (*snmp.Client, error) {
			started.Add(1)
			switch id {
			case "wait":
				select {
				case <-release:
				case <-ctx.Done():
					return nil, ctx.Err()
				}
			case "ready":
				c, err := batchClient(id)
				ready = c
				return c, err
			}
			return batchClient(id)
		}}
		var order []int
		report, err := b.Collect(t.Context(), ids, q, func(ctx context.Context, r snmp.DeviceResult) error {
			order = append(order, r.Index)
			if len(order) == 1 {
				synctest.Wait()
				if r.DeviceID != "ready" || started.Load() != 2 {
					t.Fatalf("backpressure failed %q after %d starts", r.DeviceID, started.Load())
				}
				if _, err := ready.Reader().Read(ctx, batchNameOID); !errors.Is(err, snmp.ErrClosed) {
					t.Fatal("client still open", err)
				}
				// Submitted slices must no longer be in use by the pool.
				ids[2] = "mutated"
				q.Methods[0].Name = "IF-MIB::ifName"
				close(release)
			}
			if r.Err != nil || r.CloseErr != nil || r.Status != snmp.DeviceComplete || r.Snapshot == nil {
				t.Fatalf("asset %s: %+v", r.DeviceID, r)
			}
			m, ok := r.Snapshot.Method(batchQuery().Methods[0])
			if !ok || len(m.Data) != 1 || string(m.Data[0].Value.Value.Bytes) != r.DeviceID {
				t.Fatalf("cross-device or mutable input leak: %+v", m)
			}
			return nil
		})
		if err != nil || report.Delivered != 3 || report.Complete != 3 || len(order) != 3 || order[0] != 1 {
			t.Fatal(report, order, err)
		}
		for i, id := range []string{"wait", "ready", "later"} {
			if r := report.Receipts[i]; r.Index != i || r.DeviceID != id || r.Delivery != snmp.Delivered {
				t.Fatalf("misattributed receipt %d: %+v", i, r)
			}
		}
	})
}

func TestBatchConsumerFailure(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var stopped atomic.Bool
		started := make(chan struct{})
		b := snmp.BatchCollector{Parallelism: 2, Dial: func(ctx context.Context, id string) (*snmp.Client, error) {
			switch id {
			case "inflight":
				close(started)
				<-ctx.Done()
				stopped.Store(true)
				return nil, ctx.Err()
			case "bad":
				<-started
				return batchClient(id)
			}
			panic("sent after consumer stopped")
		}}
		failure := errors.New("consumer failed")
		report, err := b.Collect(t.Context(), []string{"bad", "inflight", "unstarted"}, batchQuery(),
			func(context.Context, snmp.DeviceResult) error { return failure })
		if !errors.Is(err, failure) || !stopped.Load() || report.Complete != 1 || report.Canceled != 1 ||
			report.NotStarted != 1 || report.Delivered != 0 || report.Receipts[0].Delivery != snmp.DeliveryFailed ||
			report.Receipts[1].Delivery != snmp.NotDelivered || report.Receipts[2].Status != snmp.DeviceNotStarted {
			t.Fatalf("stopped=%t report=%+v error=%v", stopped.Load(), report, err)
		}
	})
}

func TestBatchCancelAfterRead(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		bothRunning := make(chan struct{})
		b := snmp.BatchCollector{Parallelism: 2, Dial: func(_ context.Context, id string) (*snmp.Client, error) {
			if id == "first" {
				<-bothRunning
			} else {
				close(bothRunning)
			}
			return batchClient(id)
		}}
		var consumed []int
		report, err := b.Collect(ctx, []string{"first", "second", "never"}, batchQuery(),
			func(_ context.Context, r snmp.DeviceResult) error {
				synctest.Wait() // Both workers have completed. Only this callback can succeed.
				consumed = append(consumed, r.Index)
				cancel()
				return nil
			})
		if !errors.Is(err, context.Canceled) || len(consumed) != 1 || report.Delivered != 1 ||
			report.NotStarted != 1 || report.Complete != 2 || report.Receipts[consumed[0]].Delivery != snmp.Delivered {
			t.Fatal(report, err, consumed)
		}
	})
}

func TestBatchDeviceTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b := snmp.BatchCollector{Parallelism: 1, Timeout: time.Second, Dial: func(ctx context.Context, id string) (*snmp.Client, error) {
			if id == "slow" {
				<-ctx.Done()
				return nil, ctx.Err()
			}
			return batchClient(id)
		}}
		report, err := b.Collect(t.Context(), []string{"slow", "next"}, batchQuery(),
			func(ctx context.Context, r snmp.DeviceResult) error {
				if ctx.Err() != nil || r.Index == 0 && !errors.Is(r.Err, context.DeadlineExceeded) {
					t.Fatalf("invalid timeout isolation: %v, %+v", ctx.Err(), r)
				}
				time.Sleep(2 * time.Second) // The consumer is outside both per-device deadlines.
				return nil
			})
		if err != nil || report.Complete != 1 || report.Failed != 1 || report.Delivered != 2 ||
			!report.Receipts[0].TimedOut || report.Receipts[1].TimedOut {
			t.Fatal(report, err)
		}
	})
}

func TestBatchCancelDuringRead(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		var client *snmp.Client
		b := snmp.BatchCollector{Parallelism: 1, Dial: func(_ context.Context, id string) (*snmp.Client, error) {
			c, err := snmp.New(batchReader(func(readCtx context.Context, _ snmp.OID) (snmp.Value, error) {
				cancel()
				<-readCtx.Done()
				return snmp.Value{}, readCtx.Err()
			}), snmp.WithDeviceID(id))
			client = c
			return c, err
		}}
		report, err := b.Collect(ctx, []string{"reading", "pending"}, batchQuery(),
			func(context.Context, snmp.DeviceResult) error { panic("delivery after cancellation") })
		if !errors.Is(err, context.Canceled) || report.Delivered != 0 ||
			report.Canceled != 1 || report.NotStarted != 1 {
			t.Fatalf("canceled read lost: %+v %v", report, err)
		}
		if _, err := client.Reader().Read(t.Context(), batchNameOID); !errors.Is(err, snmp.ErrClosed) {
			t.Fatalf("worker returned without closing the client: %v", err)
		}
	})
}

func TestBatchFactoryContract(t *testing.T) {
	t.Parallel()
	failure := errors.New("factory failure")
	var returned *snmp.Client
	b := snmp.BatchCollector{Dial: func(ctx context.Context, id string) (*snmp.Client, error) {
		switch id {
		case "nil":
			return nil, nil
		case "zero":
			return &snmp.Client{}, nil
		case "unbound":
			return snmp.New(fixtureMethods("unbound"))
		case "wrong":
			return batchClient("wrong-id")
		case "discovered":
			c, err := snmp.New(fixtureMethods("already discovered"), snmp.WithDeviceID(id))
			if err == nil {
				_, err = c.Discover(ctx)
			}
			return c, err
		case "error":
			c, err := batchClient(id)
			returned = c
			return c, errors.Join(failure, err)
		}
		return batchClient(id)
	}}
	ids := []string{"nil", "zero", "unbound", "wrong", "discovered", "error", "good"}
	report, err := b.Collect(t.Context(), ids, batchQuery(), func(_ context.Context, r snmp.DeviceResult) error {
		switch r.DeviceID {
		case "good":
			if r.Status != snmp.DeviceComplete || r.Err != nil {
				t.Fatalf("good: %+v", r)
			}
		case "error":
			if !errors.Is(r.Err, failure) {
				t.Fatal("factory error lost")
			}
		default:
			if !errors.Is(r.Err, snmp.ErrMalformed) || r.Snapshot != nil {
				t.Fatalf("invalid factory result: %+v", r)
			}
		}
		return nil
	})
	if err != nil || report.Delivered != len(ids) || report.Failed != len(ids)-1 || report.Complete != 1 {
		t.Fatal(report, err)
	}
	if _, err := returned.Reader().Read(t.Context(), batchNameOID); !errors.Is(err, snmp.ErrClosed) {
		t.Fatal("client returned with error was not closed")
	}
}

func TestBatchPartialAndNegativeResults(t *testing.T) {
	t.Parallel()
	b := snmp.BatchCollector{Dial: func(_ context.Context, id string) (*snmp.Client, error) {
		return snmp.New(batchReader(func(_ context.Context, oid snmp.OID) (snmp.Value, error) {
			if oid == batchNameOID && id == "partial" {
				return octets("observed"), nil
			}
			if id == "negative" {
				return snmp.Value{Kind: snmp.Missing, BERType: uint8(gosnmp.NoSuchObject)}, snmp.ErrMissing
			}
			return snmp.Value{}, snmp.ErrTransport
		}), snmp.WithDeviceID(id))
	}}
	q := batchQuery()
	q.Methods = append(q.Methods, snmp.MethodQuery{Name: "SNMPv2-MIB::sysDescr"})
	results := make([]snmp.DeviceStatus, 3)
	report, err := b.Collect(t.Context(), []string{"failed", "partial", "negative"}, q,
		func(_ context.Context, r snmp.DeviceResult) error {
			results[r.Index] = r.Status
			return nil
		})
	want := []snmp.DeviceStatus{snmp.DeviceFailed, snmp.DevicePartial, snmp.DeviceComplete}
	if err != nil || !slices.Equal(results, want) || report.Delivered != len(want) {
		t.Fatal(report, err)
	}
}

func TestBatchManagedBudgets(t *testing.T) {
	t.Parallel()
	assets := map[string]snmp.Config{}
	for id, limit := range map[string]int{"exhausted": 3, "sufficient": 4} {
		gets := map[string]gosnmp.SnmpPDU{
			".1.3.6.1.2.1.1.1.0": {Type: gosnmp.OctetString, Value: []byte("Cisco C3550")},
			".1.3.6.1.2.1.1.2.0": {Type: gosnmp.ObjectIdentifier, Value: ".1.3.6.1.4.1.9.1.366"},
			".1.3.6.1.2.1.1.7.0": {Type: gosnmp.Integer, Value: 6},
		}
		if limit == 4 {
			gets["."+batchNameOID] = gosnmp.SnmpPDU{Type: gosnmp.OctetString, Value: []byte(id)}
		}
		cfg, _ := openAgent(t, gets, nil)
		cfg.MaxRequests = limit
		assets[id] = cfg
	}
	b := snmp.BatchCollector{Dial: func(ctx context.Context, id string) (*snmp.Client, error) {
		return snmp.Dial(ctx, assets[id], snmp.WithDeviceID(id))
	}}
	q := snmp.CollectionQuery{Methods: []snmp.MethodQuery{{Name: "system.name"}}}
	report, err := b.Collect(t.Context(), []string{"exhausted", "sufficient"}, q,
		func(_ context.Context, r snmp.DeviceResult) error {
			if r.Platform.Driver != "layer3.c3550" || r.Index == 0 && !errors.Is(r.Err, snmp.ErrBudgetExceeded) ||
				r.Index == 1 && r.Err != nil {
				t.Fatalf("unexpected budget or platform: %+v", r)
			}
			return nil
		})
	if err != nil || report.Complete != 1 || report.Failed != 1 || report.Delivered != 2 {
		t.Fatal(report, err)
	}
}

func BenchmarkBatchCollect(b *testing.B) {
	ids := make([]string, 64)
	for i := range ids {
		ids[i] = strconv.Itoa(i)
	}
	collector := snmp.BatchCollector{Dial: func(_ context.Context, id string) (*snmp.Client, error) {
		return batchClient(id)
	}}
	consume := func(context.Context, snmp.DeviceResult) error { return nil }
	q := batchQuery()
	b.ReportAllocs()
	for b.Loop() {
		report, err := collector.Collect(b.Context(), ids, q, consume)
		if err != nil || report.Complete != len(ids) {
			b.Fatal(report, err)
		}
	}
}

func TestBatchRequestTimeout(t *testing.T) {
	t.Parallel()
	server, port := loopback(t)
	defer server.Close()
	// GoSNMP also uses Timeout for dialing. Apply the short deadline only
	// after connecting so the test observes a silent peer on a busy runner.
	session := &gosnmp.GoSNMP{Target: "127.0.0.1", Port: port, Version: gosnmp.Version2c,
		Community: "fixture", Timeout: 2 * time.Second, Context: t.Context()}
	if err := session.Connect(); err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	session.Timeout = 50 * time.Millisecond
	var sent int
	session.OnSent = func(*gosnmp.GoSNMP) { sent++ }
	b := snmp.BatchCollector{Timeout: 10 * time.Second, Dial: func(_ context.Context, id string) (*snmp.Client, error) {
		return snmp.Wrap(session, 1, snmp.WithDeviceID(id))
	}}
	report, err := b.Collect(t.Context(), []string{"silent"}, batchQuery(), func(_ context.Context, result snmp.DeviceResult) error {
		if !errors.Is(result.Err, snmp.ErrRequestTimeout) || !errors.Is(result.Err, snmp.ErrTransport) || errors.Is(result.Err, context.DeadlineExceeded) {
			t.Errorf("request deadline misclassified: %v", result.Err)
		}
		return nil
	})
	if err != nil || sent != 1 || report.Delivered != 1 || report.Failed != 1 || !report.Receipts[0].TimedOut {
		t.Fatal(sent, report, err)
	}
}

// serveBatch replies once to each expected request. A retry after the
// last reply would hit the client timeout or its operation budget.
func serveBatch(t *testing.T, name string, wants []gosnmp.PDUType, reply func(*gosnmp.SnmpPacket)) uint16 {
	t.Helper()
	server, port := loopback(t)
	done := make(chan struct{})
	go func() {
		defer close(done)
		codec := &gosnmp.GoSNMP{Version: gosnmp.Version2c}
		for _, op := range wants {
			var buf [4096]byte
			n, addr, err := server.ReadFromUDP(buf[:])
			if err != nil {
				t.Error(err)
				return
			}
			q, err := codec.SnmpDecodePacket(buf[:n])
			if err != nil || q.PDUType != op || len(q.Variables) != 1 || q.Variables[0].Name != name {
				t.Errorf("unexpected request for %s, want %v, err=%v", name, op, err)
				return
			}
			reply(q)
			q.PDUType = gosnmp.GetResponse
			data, err := q.MarshalMsg()
			if err != nil {
				t.Error(err)
				return
			}
			if _, err := server.WriteToUDP(data, addr); err != nil {
				t.Error(err)
				return
			}
		}
	}()
	t.Cleanup(func() { server.Close(); <-done })
	return port
}

func TestBatchProtocolRejection(t *testing.T) {
	t.Parallel()
	port := serveBatch(t, "."+batchNameOID, []gosnmp.PDUType{gosnmp.GetRequest}, func(p *gosnmp.SnmpPacket) {
		p.Error, p.ErrorIndex = gosnmp.NoAccess, 1
	})
	b := snmp.BatchCollector{Dial: func(ctx context.Context, id string) (*snmp.Client, error) {
		cfg := snmp.Config{Target: "127.0.0.1", Port: port, Community: "fixture", Timeout: time.Second, Retries: 1}
		return snmp.Dial(ctx, cfg, snmp.WithDeviceID(id))
	}}
	report, err := b.Collect(t.Context(), []string{"denied"}, batchQuery(), func(_ context.Context, result snmp.DeviceResult) error {
		if !errors.Is(result.Err, snmp.ErrProtocolRejected) || errors.Is(result.Err, snmp.ErrRequestTimeout) || errors.Is(result.Err, snmp.ErrMissing) {
			t.Errorf("rejection misclassified: %v", result.Err)
		}
		return nil
	})
	if err != nil || report.Delivered != 1 || report.Failed != 1 || report.Receipts[0].TimedOut {
		t.Fatal(report, err)
	}
}

func TestBatchImpliedPrefixLimit(t *testing.T) {
	t.Parallel()
	const symbol = "NET-SNMP-AGENT-MIB::nsLogType"
	root, err := snmp.DefaultCatalog().Resolve(symbol)
	if err != nil {
		t.Fatal(err)
	}
	prefix := "." + string(root) + ".2"
	port := serveBatch(t, prefix, []gosnmp.PDUType{gosnmp.GetRequest, gosnmp.GetNextRequest}, func(p *gosnmp.SnmpPacket) {
		oid := prefix
		if p.PDUType == gosnmp.GetNextRequest {
			oid += ".65"
		}
		p.Variables[0] = gosnmp.SnmpPDU{Name: oid, Type: gosnmp.Integer, Value: 1}
	})
	b := snmp.BatchCollector{Dial: func(ctx context.Context, id string) (*snmp.Client, error) {
		cfg := snmp.Config{Target: "127.0.0.1", Port: port, Community: "fixture", Timeout: time.Second, MaxRows: 1, MaxRequests: 2}
		return snmp.Dial(ctx, cfg, snmp.WithDeviceID(id))
	}}
	q := snmp.MethodQuery{Name: symbol, Prefix: "2"}
	report, err := b.Collect(t.Context(), []string{"limited"}, snmp.CollectionQuery{Methods: []snmp.MethodQuery{q}}, func(_ context.Context, r snmp.DeviceResult) error {
		if r.Snapshot == nil || !errors.Is(r.Err, snmp.ErrBudgetExceeded) {
			t.Fatalf("expected a partial observation: %v", r.Err)
		}
		rows, ok := r.Snapshot.Method(q)
		if !ok || rows.Completion != snmp.Partial || len(rows.Data) != 1 || rows.Data[0].Index != "2" {
			t.Fatal(rows, ok)
		}
		return nil
	})
	if err != nil || report.Partial != 1 || report.Delivered != 1 {
		t.Fatal(report, err)
	}
}

type partialAssetReader struct{ batchReader }

func (partialAssetReader) Walk(context.Context, snmp.OID, func(snmp.Index, snmp.Value) error) (snmp.Observation, error) {
	return snmp.Observation{Completion: snmp.Partial}, snmp.ErrTransport
}

func TestBatchPartialSystemEvidence(t *testing.T) {
	t.Parallel()
	b := snmp.BatchCollector{Dial: func(_ context.Context, id string) (*snmp.Client, error) {
		return snmp.New(partialAssetReader{func(_ context.Context, oid snmp.OID) (snmp.Value, error) {
			switch oid {
			case "1.3.6.1.2.1.1.1.0":
				return octets("test agent"), nil
			case batchNameOID:
				return snmp.Value{}, snmp.ErrRequestTimeout
			default:
				return snmp.Value{}, snmp.ErrMissing
			}
		}}, snmp.WithDeviceID(id))
	}}
	q := snmp.CollectionQuery{Inventory: &snmp.InventoryQuery{}}
	report, err := b.Collect(t.Context(), []string{"asset"}, q, func(_ context.Context, r snmp.DeviceResult) error {
		if r.Snapshot == nil || r.Snapshot.Inventory().System().Data.Description.State != snmp.Present || !errors.Is(r.Err, snmp.ErrRequestTimeout) {
			t.Errorf("missing system evidence: %+v", r)
		}
		return nil
	})
	if err != nil || report.Partial != 1 || report.Delivered != 1 {
		t.Fatal(report, err)
	}
}
