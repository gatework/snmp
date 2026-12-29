package inventory

import (
	"slices"
	"testing"

	"github.com/gatework/snmp/internal/model"
)

func TestChassisSerialOrder(t *testing.T) {
	chassis := model.Field[uint32]{State: model.Present, Value: 3}
	text := func(s string) model.Field[string] { return model.Field[string]{State: model.Present, Value: s} }
	rows := []Entity{
		{ID: 1, Class: chassis, Description: text("serial#: inferred")},
		{ID: 10, Class: chassis, Serial: text("late")},
		{ID: 2, Class: chassis, Serial: text("first")},
		{ID: 3, Serial: text("component")},
	}
	for range 2 {
		first := rows[0].ID
		if got := ChassisSerial(rows); got != text("first") || rows[0].ID != first {
			t.Fatal(got, rows)
		}
		slices.Reverse(rows)
	}
	if got := ChassisSerial(rows[:1]); got != text("inferred") {
		t.Fatal(got)
	}
	if got := ChassisSerial(rows[3:]); got.State != model.Absent {
		t.Fatal(got)
	}
}
