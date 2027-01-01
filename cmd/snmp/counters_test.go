package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/gatework/snmp"
)

var updateCounters = flag.Bool("update-counter-fixture", false, "refresh the authorized synthetic counter recording")

func sampleFixture(t *testing.T, after bool) snmp.CounterSnapshot {
	t.Helper()
	var cells []snmp.VarBind
	add := func(name string, id int, value snmp.Value) {
		oid, err := snmp.DefaultCatalog().Resolve(snmp.Symbol(name))
		if err != nil {
			t.Fatal(err)
		}
		if id != 0 {
			oid += snmp.OID(fmt.Sprintf(".%d", id))
		}
		cells = append(cells, snmp.VarBind{OID: oid, Value: value})
	}
	n, at := uint64(0), demoReader{}.SnapshotTime().Add(-time.Minute)
	if after {
		n = 1
		at = at.Add(time.Minute)
	}
	add("SNMPv2-MIB::sysUpTime", 0, snmp.Value{Kind: snmp.Unsigned, Uint: 10000 + n*6000})
	for _, id := range []int{1, 2} {
		add("IF-MIB::ifIndex", id, number(int64(id)))
		add("IF-MIB::ifName", id, text(fmt.Sprintf("eth%d", id)))
		add("IF-MIB::ifCounterDiscontinuityTime", id, snmp.Value{Kind: snmp.Unsigned})
		for _, name := range []string{
			"ifHCInOctets", "ifHCOutOctets", "ifHCInUcastPkts", "ifHCOutUcastPkts", "ifHCInMulticastPkts", "ifHCOutMulticastPkts",
			"ifHCInBroadcastPkts", "ifHCOutBroadcastPkts", "ifInErrors", "ifOutErrors", "ifInDiscards", "ifOutDiscards", "ifInUnknownProtos",
		} {
			value := uint64(0)
			switch {
			case strings.HasSuffix(name, "Octets"):
				value = (1 << 53) + 1 + 60000*n
			case strings.HasSuffix(name, "Pkts"):
				value = 1000 + n*60
			case name == "ifInErrors":
				value = 7 + n*3
			}
			add("IF-MIB::"+name, id, snmp.Value{Kind: snmp.Unsigned, Uint: value})
		}
	}
	replay, err := snmp.NewReplay(cells, nil, at)
	if err != nil {
		t.Fatal(err)
	}
	client, err := snmp.New(replay, snmp.WithDeviceID(defaultDevice))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	got, err := client.Device().Ports().SampleCounters(t.Context(), snmp.CounterQuery{Interfaces: []snmp.IfIndex{1, 2}})
	if err != nil || got.Completion() != snmp.Complete {
		t.Fatal(err, got.Completion())
	}
	return got
}

func TestCounterRecording(t *testing.T) {
	before, after := sampleFixture(t, false), sampleFixture(t, true)
	rates, err := snmp.RateReport(before, after, []snmp.CounterBound{{Interface: 1, MaxBitsPerSecond: 1000000000, MaxEventsPerSecond: 10000000}})
	if err != nil {
		t.Fatal(err)
	}
	rows := func(r snmp.Report) []snmp.ResultRowV2 {
		req := snmp.PageRequest{Snapshot: "fixture", Device: defaultDevice, Limit: 100}
		page, err := r.PageV2(req)
		if err != nil || len(page.Rows) != 26 || page.Next != "" || page.Completion != "complete" {
			t.Fatal(err, len(page.Rows), page.Completion)
		}
		if _, err := r.Page(req); err == nil {
			t.Fatal("accepted on v1")
		}
		req.Device = "other"
		if _, err := r.PageV2(req); err == nil {
			t.Fatal("mislabeled device")
		}
		return page.Rows
	}
	output := publishedCounters{Device: defaultDevice, Counters: rows(after.CounterReport()), Rates: rows(rates)}
	for _, row := range output.Rates {
		c := row.Counter
		if row.IfIndex == 1 && (c.Reason != "" || c.PerSecond == nil || c.Delta == "") {
			t.Fatal(row, *c)
		}
		if row.IfIndex == 2 && (c.Reason != string(snmp.CounterUnbounded) || c.PerSecond != nil || c.Delta != "" || c.Value == "" || c.PreviousValue == "") {
			t.Fatal(row, *c)
		}
	}
	raw, err := json.Marshal(output)
	if err != nil {
		t.Fatal(err)
	}
	raw = bytes.ReplaceAll(raw, []byte("},{"), []byte("},\n{"))
	raw = append(raw, '\n')
	if *updateCounters {
		if err := os.WriteFile("testdata/counters.json", raw, 0600); err != nil {
			t.Fatal(err)
		}
	} else if !bytes.Equal(raw, counterRecording) {
		t.Fatal("review changes and refresh testdata/counters.json with -update-counter-fixture")
	}
}
