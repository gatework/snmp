package snmp_test

import (
	"errors"
	"testing"
	"time"

	"github.com/gatework/snmp"
)

func TestSwitchingPVID(t *testing.T) {
	t.Parallel()
	const bridge snmp.OID = "1.3.6.1.2.1.17.1.4.1.2"
	const ingress snmp.OID = "1.3.6.1.2.1.17.7.1.4.5.1.1.8"
	at := time.Unix(100, 0)
	// No egress table is recorded. The PVID is independently observable.
	replay, err := snmp.NewReplay([]snmp.VarBind{{OID: bridge + ".8", Value: integer(42)}, {OID: ingress, Value: integer(100)}}, map[snmp.OID]snmp.Completion{bridge: snmp.Complete}, at)
	if err != nil {
		t.Fatal(err)
	}
	sw := openClient(t, replay).Device().Switching()
	got, err := sw.PVID(t.Context(), 42)
	want := snmp.PortPVID{Interface: 42, Source: "Q-BRIDGE-MIB::dot1qPvid", Index: "8", PVID: snmp.Field[snmp.VLANIndex]{State: snmp.Present, Value: 100}}
	if err != nil || got.Completion != snmp.Complete || !got.ObservedAt.Equal(at) || got.Data != want {
		t.Fatal(got, err)
	}
	if _, err = sw.PVID(t.Context(), 0); !errors.Is(err, snmp.ErrMalformed) {
		t.Fatal(err)
	}
}
