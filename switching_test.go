package snmp_test

import (
	"encoding/json"
	"slices"
	"testing"
	"time"

	"github.com/gatework/snmp"
)

func TestDatabaseZeroIsNotAnAbsentDatabase(t *testing.T) {
	t.Parallel()
	const (
		q       snmp.OID = "1.3.6.1.2.1.17.7.1.2.2.1.2"
		bridge  snmp.OID = "1.3.6.1.2.1.17.4.3.1.2"
		mapping snmp.OID = "1.3.6.1.2.1.17.1.4.1.2"
		reverse snmp.OID = "1.3.6.1.2.1.17.7.1.4.2.1.3"
	)
	for _, tc := range []struct {
		source snmp.OID
		state  snmp.State
		count  int
	}{
		{q + ".0.0.1.2.3.4.5", snmp.Present, 1},
		{bridge + ".0.1.2.3.4.5", snmp.Absent, 0},
	} {
		r, err := snmp.NewReplay([]snmp.VarBind{{OID: tc.source, Value: integer(3)}, {OID: mapping + ".3", Value: integer(42)}},
			map[snmp.OID]snmp.Completion{q: snmp.Complete, bridge: snmp.Complete, "1.3.6.1.2.1.17.7.1.2.2.1.3": snmp.Complete, "1.3.6.1.2.1.17.4.3.1.3": snmp.Complete, mapping: snmp.Complete, reverse: snmp.Complete}, time.Unix(123, 0))
		if err != nil {
			t.Fatal(err)
		}
		sw := openClient(t, r).Device().Switching()
		all, err := sw.Forwarding(t.Context())
		if err != nil || len(all.Data) != 1 || all.Data[0].Key.ID.State != tc.state || all.Data[0].VLANs.Len() != 0 {
			t.Fatal(all, err)
		}
		filtered, err := sw.Database(t.Context(), 0)
		if err != nil || len(filtered.Data) != tc.count {
			t.Fatal(filtered, err)
		}
	}
}

func TestVLANSetImmutable(t *testing.T) {
	t.Parallel()
	ids := []snmp.VLANIndex{20, 10, 10}
	values := snmp.NewVLANSet(ids...)
	ids[0] = 0
	values.Values()[0] = 0
	if values.Len() != 2 || !values.Contains(20) || values.Contains(0) || !slices.Equal(slices.Collect(values.All()), []snmp.VLANIndex{10, 20}) {
		t.Fatal(values.Values())
	}
	data, err := json.Marshal(values)
	if err != nil || string(data) != "[10,20]" {
		t.Fatal(string(data), err)
	}
	data, err = json.Marshal(snmp.VLANSet{})
	if err != nil || string(data) != "[]" {
		t.Fatal(string(data), err)
	}
}
