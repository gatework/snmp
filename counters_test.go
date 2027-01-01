package snmp_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"math"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gatework/snmp"
)

var observedCounters = []snmp.Symbol{
	"IF-MIB::ifHCInOctets", "IF-MIB::ifHCOutOctets", "IF-MIB::ifHCInUcastPkts", "IF-MIB::ifHCOutUcastPkts",
	"IF-MIB::ifHCInMulticastPkts", "IF-MIB::ifHCOutMulticastPkts", "IF-MIB::ifHCInBroadcastPkts", "IF-MIB::ifHCOutBroadcastPkts",
	"IF-MIB::ifInErrors", "IF-MIB::ifOutErrors", "IF-MIB::ifInDiscards", "IF-MIB::ifOutDiscards", "IF-MIB::ifInUnknownProtos",
}

func counterReplay(tb testing.TB, n int, at time.Time, uptime, bytesIn uint64, errorsIn uint32) *snmp.Replay {
	tb.Helper()
	cat := snmp.DefaultCatalog()
	var records []snmp.VarBind
	scopes := map[snmp.OID]snmp.Completion{}
	add := func(symbol snmp.Symbol, idx int, val snmp.Value) {
		root, e := cat.Resolve(symbol)
		if e != nil {
			tb.Fatal(e)
		}
		if idx != 0 {
			scopes[root] = snmp.Complete
			root += "." + snmp.OID(strconv.Itoa(idx))
		}
		records = append(records, snmp.VarBind{OID: root, Value: val})
	}
	add("SNMPv2-MIB::sysUpTime", 0, snmp.Value{Kind: snmp.Unsigned, Uint: uptime})
	add("SNMPv2-MIB::sysDescr", 0, octets("fixture"))
	add("SNMPv2-MIB::sysObjectID", 0, snmp.Value{Kind: snmp.ObjectID, OID: "1.3.6.1.4.1.32473.1"})
	add("SNMPv2-MIB::sysServices", 0, integer(2))
	for j := 1; j <= n; j++ {
		add("IF-MIB::ifIndex", j, integer(int64(j)))
		add("IF-MIB::ifName", j, octets("eth"+strconv.Itoa(j)))
		add("IF-MIB::ifCounterDiscontinuityTime", j, integer(0))
		for _, sym := range observedCounters {
			var value uint64
			switch sym {
			case "IF-MIB::ifHCInOctets":
				value = bytesIn
			case "IF-MIB::ifInErrors":
				value = uint64(errorsIn)
			}
			add(sym, j, snmp.Value{Kind: snmp.Unsigned, Uint: value})
		}
	}
	r, err := snmp.NewReplay(records, scopes, at)
	if err != nil {
		tb.Fatal(err)
	}
	return r
}

func counterWindow(t *testing.T, at int64, ticks, n uint64, errCount uint32) snmp.CounterSnapshot {
	t.Helper()
	c := openClient(t, counterReplay(t, 2, time.Unix(at, 0), ticks, n, errCount), snmp.WithDeviceID("west"))
	s, err := c.Device().Collect(t.Context(), snmp.CollectionQuery{Counters: &snmp.CounterQuery{}})
	if err != nil || s.Counters().Len() != 2 || s.Counters().Completion() != snmp.Complete {
		t.Fatal(s, err)
	}
	return s.Counters()
}

func TestCountersAcrossProcesses(t *testing.T) {
	t.Parallel()
	a := counterWindow(t, 100, 2000, math.MaxUint64-99, math.MaxUint32-1)
	b := counterWindow(t, 110, 3000, 100, 1)
	wire, err := json.Marshal(a)
	if err != nil || !bytes.Contains(wire, []byte(`"18446744073709551516"`)) {
		t.Fatal("64 bit representation", err)
	}
	previous, err := snmp.ParseCounterSnapshot(wire)
	if err != nil || previous.DeviceID() != "west" || previous.Len() != 2 {
		t.Fatal(err)
	}
	for row := range previous.All() {
		row.Readings[0].Counter.Value.Value = 0
	}
	bound := snmp.CounterBound{Interface: 1, MaxBitsPerSecond: 1_000_000_000, MaxEventsPerSecond: 5_000_000}
	report, err := snmp.CompareCounters(previous, b, []snmp.CounterBound{bound})
	if err != nil || report.Interval != 10*time.Second || len(report.Metrics) != 26 {
		t.Fatal(err, report)
	}
	for _, m := range report.Metrics {
		switch {
		case m.Interface == 2:
			if m.Delta.State == snmp.Present || m.Reason != snmp.CounterUnbounded {
				t.Fatal(m)
			}
		case m.Metric == snmp.InOctets:
			if m.Delta.Value != 200 || m.BitsPerSecond.Value != 160 || m.PerSecond.Value != 20 || m.Reason != "" {
				t.Fatal(m)
			}
		case m.Metric == snmp.InErrors:
			if m.Delta.Value != 3 || m.BitsPerSecond.State != snmp.Unknown || m.PerSecond.Value != 0.3 {
				t.Fatal(m)
			}
		default:
			if m.Delta.State != snmp.Present || m.Delta.Value != 0 {
				t.Fatal(m)
			}
		}
	}
	if _, err = snmp.CompareCounters(a, b, []snmp.CounterBound{bound, bound}); !errors.Is(err, snmp.ErrMalformed) {
		t.Fatal(err)
	}
	for _, tc := range [][2]string{
		{`"completion":1`, `"completion":3`}, {`"index_completion":1`, `"index_completion":0`},
		{`"version":1`, `"version":2`}, {`"version":1`, `"version":1,"version":1`}, {"ifHCInOctets", "ifOutOctets"}, {"18446744073709551516", "18446744073709551616"}, {`"width":64`, `"width":32`}, {`"if_index":2`, `"if_index":1`}} {
		changed := strings.Replace(string(wire), tc[0], tc[1], 1)
		if changed == string(wire) {
			t.Fatal("missing fixture token", tc[0])
		}
		if _, err = snmp.ParseCounterSnapshot([]byte(changed)); !errors.Is(err, snmp.ErrMalformed) {
			t.Fatal(tc, err)
		}
	}
}

func TestCountersBatchIsolation(t *testing.T) {
	t.Parallel()
	r := counterReplay(t, 2, time.Unix(1, 0), 100, 900, 1)
	query := snmp.CollectionQuery{Counters: &snmp.CounterQuery{Interfaces: []snmp.IfIndex{2, 2}}}
	collector := snmp.BatchCollector{Parallelism: 1, Dial: func(_ context.Context, id string) (*snmp.Client, error) { return snmp.New(r, snmp.WithDeviceID(id)) }}
	var samples []snmp.CounterSnapshot
	report, err := collector.Collect(t.Context(), []string{"west", "east"}, query, func(_ context.Context, v snmp.DeviceResult) error {
		query.Counters.Interfaces[0] = 1
		if v.Err != nil {
			return v.Err
		}
		samples = append(samples, v.Snapshot.Counters())
		return nil
	})
	if err != nil || report.Complete != 2 || len(samples) != 2 {
		t.Fatal(report, err)
	}
	for _, s := range samples {
		rows := slices.Collect(s.All())
		if len(rows) != 1 || rows[0].Index != 2 {
			t.Fatal(rows)
		}
	}
	if _, err = snmp.CompareCounters(samples[0], samples[1], nil); !errors.Is(err, snmp.ErrCounterScope) {
		t.Fatal(err)
	}
}

func TestCounterSamplingClocks(t *testing.T) {
	t.Parallel()
	first := counterWindow(t, 100, 2000, 77, 0)
	for _, tc := range []struct {
		at    int64
		ticks uint64
		want  snmp.CounterReason
	}{
		{99, 1900, snmp.CounterClock}, {100, 2000, snmp.CounterClock}, {110, 123, snmp.CounterRestart}, {110, 5000, snmp.CounterRestart},
	} {
		b := counterWindow(t, tc.at, tc.ticks, 78, 0)
		r, err := snmp.CompareCounters(first, b, nil)
		if err != nil || r.Reason != tc.want || r.Metrics[0].Delta.State == snmp.Present {
			t.Fatal(r, err)
		}
	}
	wrap := counterWindow(t, 100, math.MaxUint32-499, 77, 0)
	after := counterWindow(t, 110, 500, 78, 0)
	if r, err := snmp.CompareCounters(wrap, after, nil); err != nil || r.Reason != snmp.CounterUptimeWrap {
		t.Fatal(r, err)
	}
}

type counterReads struct {
	*snmp.Replay
	gets, walks int
}

func (r *counterReads) Read(ctx context.Context, oid snmp.OID) (snmp.Value, error) {
	r.gets++
	return r.Replay.Read(ctx, oid)
}

func (r *counterReads) Walk(ctx context.Context, root snmp.OID, yield func(snmp.Index, snmp.Value) error) (snmp.Observation, error) {
	r.walks++
	return r.Replay.Walk(ctx, root, yield)
}

func TestCounterObservationBudget(t *testing.T) {
	t.Parallel()
	r := &counterReads{Replay: counterReplay(t, 2, time.Unix(1, 0), 100, 900, 1)}
	d := openClient(t, r).Device()
	for _, id := range []snmp.IfIndex{0, 1 << 31} {
		_, err := d.Collect(t.Context(), snmp.CollectionQuery{Counters: &snmp.CounterQuery{Interfaces: []snmp.IfIndex{1, id}}})
		if !errors.Is(err, snmp.ErrMalformed) || r.gets+r.walks != 0 {
			t.Fatal(err, r)
		}
	}
	q := snmp.CounterQuery{Interfaces: []snmp.IfIndex{1, 1}}
	a, err := d.Ports().SampleCounters(t.Context(), q)
	if err != nil || a.Len() != 1 || r.gets != 20 || r.walks != 0 {
		t.Fatal(err, r)
	}
	r.gets = 0
	s, err := d.Collect(t.Context(), snmp.CollectionQuery{Counters: &snmp.CounterQuery{}, Methods: []snmp.MethodQuery{{Name: "IF-MIB::ifHCInOctets"}}})
	if err != nil || s.Counters().Len() != 2 || r.gets != 2 || r.walks != 18 {
		t.Fatal(err, r)
	}
}

func BenchmarkSampleCounters(b *testing.B) {
	for _, n := range []int{1, 48, 2048} {
		b.Run(strconv.Itoa(n), func(b *testing.B) {
			r := &counterReads{Replay: counterReplay(b, n, time.Unix(100, 0), 2000, 900, 1)}
			c, err := snmp.New(r, snmp.WithDeviceID("west"))
			if err != nil {
				b.Fatal(err)
			}
			p := c.Device().Ports()
			q := snmp.CounterQuery{}
			if n == 1 {
				q.Interfaces = []snmp.IfIndex{1}
			}
			b.ReportAllocs()
			for b.Loop() {
				s, err := p.SampleCounters(b.Context(), q)
				if err != nil || s.Len() != n {
					b.Fatal(err, s.Len())
				}
			}
			b.ReportMetric(float64(r.gets)/float64(b.N), "gets/op")
			b.ReportMetric(float64(r.walks)/float64(b.N), "walks/op")
		})
	}
}

type mixedIndexReader struct{ *snmp.Replay }

func (r mixedIndexReader) Read(ctx context.Context, oid snmp.OID) (snmp.Value, error) {
	if oid == "1.3.6.1.2.1.2.2.1.1.2" {
		return snmp.Value{}, snmp.ErrNoSuchObject
	}
	return r.Replay.Read(ctx, oid)
}

func TestBatchPartialCounters(t *testing.T) {
	t.Parallel()
	r := mixedIndexReader{counterReplay(t, 2, time.Unix(100, 0), 2000, 100, 1)}
	b := snmp.BatchCollector{Dial: func(_ context.Context, id string) (*snmp.Client, error) { return snmp.New(r, snmp.WithDeviceID(id)) }}
	q := snmp.CollectionQuery{Counters: &snmp.CounterQuery{Interfaces: []snmp.IfIndex{1, 2}}}
	report, err := b.Collect(t.Context(), []string{"west"}, q, func(_ context.Context, result snmp.DeviceResult) error {
		s := result.Snapshot.Counters()
		if !errors.Is(result.Err, snmp.ErrIncomplete) || s.Completion() != snmp.Partial || s.Len() != 1 {
			t.Errorf("mixed observation: %v, completion=%v, size=%d", result.Err, s.Completion(), s.Len())
		}
		data, err := json.Marshal(s)
		if err != nil {
			return err
		}
		var copyOf snmp.CounterSnapshot
		if err = json.Unmarshal(data, &copyOf); err != nil {
			return err
		}
		if err = json.Unmarshal([]byte("{}"), &copyOf); !errors.Is(err, snmp.ErrMalformed) || copyOf.Len() != 1 || copyOf.Completion() != snmp.Partial {
			t.Errorf("invalid import clobbered partial result: %v", err)
		}
		return nil
	})
	if err != nil || report.Partial != 1 || report.Complete != 0 {
		t.Fatal(report, err)
	}
}

type cappedCounters struct{ *snmp.Replay }

func (cappedCounters) ColumnLimit() int { return 1 }

func TestSelectedCounterLimit(t *testing.T) {
	t.Parallel()
	r := cappedCounters{counterReplay(t, 2, time.Unix(100, 0), 2000, 100, 1)}
	p := openClient(t, r).Device().Ports()
	s, err := p.SampleCounters(t.Context(), snmp.CounterQuery{Interfaces: []snmp.IfIndex{2, 3, 3}})
	if err != nil || s.Len() != 1 || s.Completion() != snmp.Complete {
		t.Fatal("absence consumed limit", err, s.Len())
	}
	s, err = p.SampleCounters(t.Context(), snmp.CounterQuery{Interfaces: []snmp.IfIndex{2, 1}})
	if !errors.Is(err, snmp.ErrIncomplete) || !errors.Is(err, snmp.ErrBudgetExceeded) || s.Len() != 1 || s.Completion() != snmp.Partial {
		t.Fatal("limit ignored", err, s.Len())
	}
	for port := range s.All() {
		if port.Index != 1 || port.Readings[0].Counter.State != snmp.Present {
			t.Fatal(port)
		}
	}
}

func FuzzCounterSnapshot(f *testing.F) {
	r := counterReplay(f, 1, time.Unix(100, 0), 2000, math.MaxUint64, 1)
	c, err := snmp.New(r, snmp.WithDeviceID("west"))
	if err != nil {
		f.Fatal(err)
	}
	s, err := c.Device().Ports().SampleCounters(f.Context(), snmp.CounterQuery{})
	if err != nil {
		f.Fatal(err)
	}
	data, err := json.Marshal(s)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(data)
	f.Add([]byte("{}"))
	f.Fuzz(func(t *testing.T, input []byte) {
		got, err := snmp.ParseCounterSnapshot(input)
		if err != nil {
			if !errors.Is(err, snmp.ErrMalformed) {
				t.Fatal(err)
			}
			return
		}
		canonical, err := json.Marshal(got)
		if err != nil {
			t.Fatal(err)
		}
		var buf bytes.Buffer
		if err = json.Compact(&buf, input); err != nil || !bytes.Equal(canonical, buf.Bytes()) {
			t.Fatal("accepted inconsistent document")
		}
	})
}

type conflictingCounterReader struct{ *snmp.Replay }

func (r conflictingCounterReader) Read(ctx context.Context, oid snmp.OID) (snmp.Value, error) {
	if oid == "1.3.6.1.2.1.2.2.1.1.2" {
		return integer(1), nil
	}
	return r.Replay.Read(ctx, oid)
}

func TestCounterIndexConflict(t *testing.T) {
	t.Parallel()
	before := counterWindow(t, 100, 2000, 100, 0)
	r := conflictingCounterReader{counterReplay(t, 2, time.Unix(110, 0), 3000, 200, 1)}
	d := openClient(t, r, snmp.WithDeviceID("west")).Device()
	after, err := d.Ports().SampleCounters(t.Context(), snmp.CounterQuery{Interfaces: []snmp.IfIndex{1, 2}})
	if !errors.Is(err, snmp.ErrMalformed) || !errors.Is(err, snmp.ErrIncomplete) || after.Len() != 1 {
		t.Fatal(after, err)
	}
	got, err := snmp.CompareCounters(before, after, []snmp.CounterBound{{Interface: 1, MaxBitsPerSecond: 1000}})
	if err != nil || got.Reason != snmp.CounterIncomplete || after.IndexCompletion() != snmp.Partial || got.Metrics[0].Delta.State != snmp.Unknown || got.Metrics[0].After.Counter.Value.Value != 200 {
		t.Fatal(after.IndexCompletion(), got.Metrics[0], err)
	}
}
