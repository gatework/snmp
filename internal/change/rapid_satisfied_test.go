package change

import (
	"context"
	"errors"
	"testing"

	"github.com/gatework/snmp/internal/model"
)

func TestRapidAlreadySatisfied(t *testing.T) {
	for _, driver := range []string{"layer2.baystack", "layer3.passport", "layer3.voss"} {
		t.Run(driver, func(t *testing.T) {
			f, _ := rapidMoveFixture(t, true)
			f.driver = driver
			f.put(t, rcVLANPortDefaultVLANID, "7", integer(100))
			d, err := f.build(t, Request{Action: PortVLAN, Interface: 7, VLAN: 100})
			if !errors.Is(err, ErrAlreadySatisfied) || !errors.Is(err, ErrConflict) || len(d.Steps) != 0 || d.ID != "" {
				t.Fatalf("expected a satisfied request without a plan, got %v, %v", d, err)
			}
		})
	}
}

func TestRapidRequiresAllEvidence(t *testing.T) {
	for _, tc := range []struct {
		key, index string
		value      model.Value
	}{
		{rcVLANPortMembers, "100", bitmap(0x80)},
		{rcVLANNotAllowToJoin, "100", bitmap(1)},
		{rcVLANPortMembers, "100", missing()},
		{rcVLANPortPerformTagging, "7", integer(3)},
		{ifIndex, "7", integer(8)},
		{rcVLANID, "100", integer(200)},
		{rcVLANPortDefaultVLANID, "7", model.Value{Kind: model.Integer, Int: 100, BERType: 0x42}},
	} {
		t.Run(tc.key, func(t *testing.T) {
			f, _ := rapidMoveFixture(t, true)
			f.put(t, rcVLANPortDefaultVLANID, "7", integer(100))
			f.put(t, tc.key, tc.index, tc.value)
			d, err := f.build(t, Request{Action: PortVLAN, Interface: 7, VLAN: 100})
			if err == nil || errors.Is(err, ErrAlreadySatisfied) || len(d.Steps) != 0 {
				t.Fatal(d, err)
			}
		})
	}
}

func TestRapidSatisfiedAfterApprovalIsDrift(t *testing.T) {
	f, d := rapidMoveFixture(t, true)
	f.put(t, rcVLANPortDefaultVLANID, "7", integer(100))
	exec := Executor{Fresh: func() model.Reader { return f }, SetOnce: func(context.Context, []model.VarBind, int) (bool, error) {
		t.Fatal("sent a SET after drift")
		return false, ErrConflict
	}}
	out, err := exec.Execute(t.Context(), Plan{doc: d})
	if !errors.Is(err, ErrConflict) || errors.Is(err, ErrAlreadySatisfied) || out.Final != Pending {
		t.Fatal(out, err)
	}
}
