package driver_test

import (
	"errors"
	"testing"
	"time"

	info "github.com/gatework/snmp/internal/driver"
)

func TestInventory(t *testing.T) {
	records := []info.VarBind{
		{OID: "1.3.6.1.4.1.25461.2.1.2.2.1.0", Value: info.Value{Kind: info.Octets, Bytes: []byte("panPA-Example")}},
		{OID: "1.3.6.1.4.1.25461.2.1.2.1.1.0", Value: info.Value{Kind: info.Octets, Bytes: []byte("11.0")}},
		{OID: "1.3.6.1.4.1.25461.2.1.2.1.3.0", Value: info.Value{Kind: info.Octets, Bytes: []byte("synthetic")}},
		{OID: "1.3.6.1.2.1.2.2.1.6.1", Value: info.Value{Kind: info.Octets, Bytes: []byte{2, 1, 2, 3, 4, 5}}},
	}
	for _, n := range []int{4, 3} {
		r, e := info.NewReplay(records[:n], nil, time.Unix(1, 0))
		if e != nil {
			t.Fatal(e)
		}
		c, _ := info.New(r)
		s, e := c.Inventory(t.Context(), info.PaloAltoInventory())
		if s.Data.Model.Value != "PA-Example" || s.Data.Version.Value != "11.0" || s.Data.SerialCandidate.Value != "synthetic" {
			t.Fatal(s)
		}
		if n == 4 && (e != nil || s.Completion != info.Complete || s.Data.MAC.Value.String() != "02:01:02:03:04:05") {
			t.Fatal(s, e)
		}
		if n == 3 && (!errors.Is(e, info.ErrOfflineMiss) || s.Completion != info.Partial) {
			t.Fatal(s, e)
		}
	}
}
