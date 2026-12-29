package change

import (
	"context"
	"errors"
	"testing"

	"github.com/gatework/snmp/internal/model"
)

func TestC1900TargetReadbackBudget(t *testing.T) {
	for _, count := range []int{1, 5} {
		f := newFixture("layer2.c1900")
		for i := range count {
			f.put(t, swPortIfIndex, decimal(int64(i+3)), integer(int64(42+i)))
		}
		f.put(t, swPortFullDuplex, "3", integer(2))
		d := f.plan(t, Request{Action: PortDuplex, Interface: 42, Duplex: "full"})
		fail := errors.New("no wire budget")
		sent := false
		e := Executor{Fresh: func() model.Reader { return f }, SetOnce: func(_ context.Context, _ []model.VarBind, reserve int) (bool, error) {
			sent = true
			// GETNEXT for each port plus its terminal probe and one field GET.
			if reserve != count+2 {
				t.Fatalf("reserved %d reads for %d ports", reserve, count)
			}
			return false, fail
		}}
		got, err := e.Execute(t.Context(), Plan{doc: d})
		if !sent || !errors.Is(err, fail) || got.Steps[0].State != Pending {
			t.Fatal(got, err)
		}
	}
}

func TestMAUTargetRejectsMissingPreservedField(t *testing.T) {
	f := newFixture("layer3.c4000")
	f.put(t, ifMauIfIndex, "42.1", integer(42))
	f.put(t, ifMauAutoNegAdminStatus, "42.1", integer(2))
	f.put(t, ifMauDefaultType, "42.1", model.Value{Kind: model.ObjectID, OID: "1.3.6.1.2.1.26.4.16"})
	d := f.plan(t, Request{Action: PortDuplex, Interface: 42, Duplex: "half"})
	d.Effects = nil
	raw, err := d.Export()
	if err != nil {
		t.Fatal(err)
	}
	if _, err = Parse(raw); !errors.Is(err, ErrInvalid) {
		t.Fatal("accepted incomplete media state", err)
	}
}
