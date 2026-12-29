package routing

import (
	"errors"
	"testing"

	"github.com/gatework/snmp/internal/model"
)

func TestMembership(t *testing.T) {
	rows := []Instance{{Name: "red", Interfaces: []model.IfIndex{4}}, {Name: "blue"}, {Name: "default", Default: true}}
	for _, m := range []map[string][]model.IfIndex{
		{"red": {7}, "blue": {7}}, {"blue": {4}}, {"unknown": {}}, {"default": {4}}, {"red": {0}},
	} {
		if owners, err := Membership(rows, m); !errors.Is(err, model.ErrMalformed) || owners != nil {
			t.Fatalf("%v: %+v %v", m, owners, err)
		}
	}
	owners, err := Membership(rows, map[string][]model.IfIndex{"red": {4}, "blue": {7}})
	if err != nil || !owners.Owns(4, "red") || !owners.Owns(7, "blue") || owners.Owns(7, "default") || !owners.Owns(3, "default") {
		t.Fatal(owners, err)
	}
}
