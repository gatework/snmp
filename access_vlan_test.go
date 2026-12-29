package snmp_test

import (
	"errors"
	"testing"
	"time"

	"github.com/gatework/snmp"
)

func TestAccessVLANReadback(t *testing.T) {
	t.Parallel()
	const mapping snmp.OID = "1.3.6.1.2.1.17.1.4.1.2"
	for _, tc := range []struct {
		label         string
		egress, plain string
		duplicate     bool
		want          error
	}{
		{"PVID alone", "\x80", "\x80", false, nil},
		{"untagged", "\x81", "\x01", false, nil},
		{"tagged", "\x81", "\x80", false, nil},
		{"inconsistent", "\x80", "\x01", false, snmp.ErrMalformed},
		{"short", "", "\x80", false, snmp.ErrMalformed},
		{"ambiguous", "\x81", "\x01", true, snmp.ErrMalformed},
	} {
		t.Run(tc.label, func(t *testing.T) {
			t.Parallel()
			records := []snmp.VarBind{
				{OID: mapping + ".8", Value: integer(42)},
				{OID: "1.3.6.1.2.1.17.7.1.4.5.1.1.8", Value: integer(100)},
				{OID: "1.3.6.1.2.1.17.7.1.4.3.1.2.100", Value: octets(tc.egress)},
				{OID: "1.3.6.1.2.1.17.7.1.4.3.1.4.100", Value: octets(tc.plain)},
			}
			if tc.duplicate {
				records = append(records, snmp.VarBind{OID: mapping + ".9", Value: integer(42)})
			}
			replay, err := snmp.NewReplay(records, map[snmp.OID]snmp.Completion{mapping: snmp.Complete}, time.Unix(100, 0))
			if err != nil {
				t.Fatal(err)
			}
			sw := openClient(t, replay).Device().Switching()
			result, err := sw.AccessVLAN(t.Context(), 42, 100)
			if !errors.Is(err, tc.want) {
				t.Fatal(result, err)
			}
			r := result.Data
			if tc.want != nil {
				if result.Completion == snmp.Complete {
					t.Fatal(result)
				}
			} else if r.Port.Value != 8 || r.PVID.Value != 100 || r.StaticEgress.State != snmp.Present || r.StaticEgress.Value != (tc.egress == "\x81") || r.StaticUntagged.State != snmp.Present || r.StaticUntagged.Value != (tc.plain == "\x01") {
				t.Fatal(result)
			}
		})
	}
}
