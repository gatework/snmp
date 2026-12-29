package protocol

import (
	"errors"
	"testing"

	"github.com/gosnmp/gosnmp"

	"github.com/gatework/snmp/internal/model"
)

func TestWalkRecordsFinalTraversalMode(t *testing.T) {
	tooBig := &gosnmp.SnmpPacket{PDUType: gosnmp.GetResponse, Error: gosnmp.TooBig}
	for _, tc := range []struct {
		name    string
		v1      bool
		packets []*gosnmp.SnmpPacket
		next    bool
	}{
		{"v1", true, []*gosnmp.SnmpPacket{response()}, true},
		{"bulk", false, []*gosnmp.SnmpPacket{response()}, false},
		{"reduced bulk", false, []*gosnmp.SnmpPacket{tooBig, response()}, false},
		{"fallback", false, []*gosnmp.SnmpPacket{tooBig, tooBig, tooBig, response()}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := script(t, tc.packets...)
			r.v1 = tc.v1
			obs, err := r.Walk(t.Context(), root, func(model.Index, model.Value) error { return nil })
			_, next := errors.AsType[NextError](err)
			if next != tc.next || obs.Completion != model.Partial || !errors.Is(err, model.ErrIncomplete) {
				t.Fatalf("GETNEXT=%v, obs=%v, err=%v", next, obs, err)
			}
		})
	}
}
