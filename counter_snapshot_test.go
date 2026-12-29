package snmp_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"testing"
	"time"

	"github.com/gatework/snmp"
)

// A host adapter may stream valid cells and then return a zero observation.
type interruptedCounters struct {
	*snmp.Replay
	root snmp.OID
}

func (r interruptedCounters) Walk(ctx context.Context, oid snmp.OID, yield func(snmp.Index, snmp.Value) error) (snmp.Observation, error) {
	obs, err := r.Replay.Walk(ctx, oid, yield)
	if oid == r.root && err == nil {
		return snmp.Observation{}, io.ErrUnexpectedEOF
	}
	return obs, err
}

func TestRestoreInterruptedCounters(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name           string
		column         snmp.Symbol
		index, reading snmp.Completion
	}{
		{"interface enumeration", "IF-MIB::ifIndex", snmp.Partial, snmp.Complete},
		{"metric", "IF-MIB::ifHCInOctets", snmp.Complete, snmp.Partial},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			oid, err := snmp.DefaultCatalog().Resolve(tt.column)
			if err != nil {
				t.Fatal(err)
			}
			r := interruptedCounters{counterReplay(t, 1, time.Unix(100, 0), 2000, 100, 1), oid}
			d := openClient(t, r, snmp.WithDeviceID("west")).Device()
			s, err := d.Ports().SampleCounters(t.Context(), snmp.CounterQuery{})
			if !errors.Is(err, snmp.ErrIncomplete) || !errors.Is(err, io.ErrUnexpectedEOF) || s.Len() != 1 {
				t.Fatal(s.Len(), err)
			}
			data, err := json.Marshal(s)
			if err != nil {
				t.Fatal(err)
			}
			got, err := snmp.ParseCounterSnapshot(data)
			if err != nil || got.Len() != 1 || got.Completion() != snmp.Partial || got.IndexCompletion() != tt.index {
				t.Fatal("lost partial sample", got.Len(), err)
			}
			first := slices.Collect(got.All())[0].Readings[0]
			if first.Completion != tt.reading || first.Counter.State != snmp.Present || first.Counter.Value.Value != 100 {
				t.Fatal(first)
			}
			// Use the same clock basis as the interrupted recording.
			otherClient := openClient(t, counterReplay(t, 1, time.Unix(110, 0), 3000, 200, 1), snmp.WithDeviceID("west"))
			other, err := otherClient.Device().Ports().SampleCounters(t.Context(), snmp.CounterQuery{})
			if err != nil {
				t.Fatal(err)
			}
			result, err := snmp.CompareCounters(got, other, []snmp.CounterBound{{Interface: 1, MaxBitsPerSecond: 1000}})
			if err != nil || result.Metrics[0].Reason != snmp.CounterIncomplete || result.Metrics[0].Delta.State == snmp.Present {
				t.Fatal(err, result)
			}
		})
	}
}
