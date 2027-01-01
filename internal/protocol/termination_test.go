package protocol

import (
	"errors"
	"testing"

	"github.com/gosnmp/gosnmp"

	"github.com/gatework/snmp/internal/model"
)

func endAt(name string) gosnmp.SnmpPDU {
	return gosnmp.SnmpPDU{Name: name, Type: gosnmp.EndOfMibView}
}

func noName(name string, index uint8) *gosnmp.SnmpPacket {
	p := response(gosnmp.SnmpPDU{Name: name, Type: gosnmp.Null})
	p.Error, p.ErrorIndex = gosnmp.NoSuchName, index
	return p
}

func TestV1AbsenceRequiresEcho(t *testing.T) {
	t.Parallel()
	wrongType, duplicate := noName(string(root), 1), noName(string(root), 1)
	wrongType.Variables[0].Type = gosnmp.Integer
	duplicate.Variables = append(duplicate.Variables, duplicate.Variables[0])
	for _, tc := range []struct {
		name string
		p    *gosnmp.SnmpPacket
		want error
	}{
		{"valid", noName("."+string(root), 1), model.ErrMissing},
		{"missing binding", &gosnmp.SnmpPacket{PDUType: gosnmp.GetResponse, Error: gosnmp.NoSuchName, ErrorIndex: 1}, model.ErrMalformed},
		{"wrong index", noName(string(root), 2), model.ErrMalformed},
		{"wrong echo", noName(num(2).Name, 1), model.ErrMalformed},
		{"wrong type", wrongType, model.ErrMalformed},
		{"duplicate binding", duplicate, model.ErrMalformed},
		{"v2 exception", response(gosnmp.SnmpPDU{Name: string(root), Type: gosnmp.NoSuchInstance}), model.ErrMalformed},
	} {
		r := script(t, tc.p)
		r.v1 = true
		_, err := r.Read(t.Context(), root)
		if !errors.Is(err, tc.want) {
			t.Errorf("%s: %v, want %v", tc.name, err, tc.want)
		}
	}
}

func TestWalkTerminationEvidence(t *testing.T) {
	t.Parallel()
	endRoot, end2 := endAt(string(root)), endAt(num(2).Name)
	for _, tc := range []struct {
		name        string
		v1          bool
		repetitions uint32
		packets     []*gosnmp.SnmpPacket
		rows        int
		want        model.Completion
	}{
		{"v1 echo", true, 0, []*gosnmp.SnmpPacket{response(num(2)), noName(num(2).Name, 1)}, 1, model.Complete},
		{"v1 stale echo", true, 0, []*gosnmp.SnmpPacket{response(num(2)), noName(string(root), 1)}, 1, model.Partial},
		{"v1 wrong index", true, 0, []*gosnmp.SnmpPacket{noName(string(root), 0)}, 0, model.Partial},
		{"v1 invalid exception", true, 0, []*gosnmp.SnmpPacket{response(endRoot)}, 0, model.Partial},
		{"getnext cardinality", false, 0, []*gosnmp.SnmpPacket{response(num(2), end2)}, 0, model.Partial},
		{"getnext unrelated end", false, 0, []*gosnmp.SnmpPacket{response(end2)}, 0, model.Partial},
		{"bulk cardinality", false, 1, []*gosnmp.SnmpPacket{response(num(2), end2)}, 0, model.Partial},
		{"bulk short packet", false, 5, []*gosnmp.SnmpPacket{response(num(2)), response(end2)}, 1, model.Complete},
		{"bulk valid repeated end", false, 5, []*gosnmp.SnmpPacket{response(num(2), end2, end2)}, 1, model.Complete},
		{"bulk stale end", false, 5, []*gosnmp.SnmpPacket{response(num(2), endRoot)}, 1, model.Partial},
		{"bulk contradictory end", false, 5, []*gosnmp.SnmpPacket{response(num(2), end2, num(3))}, 1, model.Partial},
		{"bulk unrelated exception", false, 5, []*gosnmp.SnmpPacket{response(gosnmp.SnmpPDU{Name: num(2).Name, Type: gosnmp.NoSuchObject})}, 0, model.Partial},
		{"bulk mixed exception", false, 5, []*gosnmp.SnmpPacket{response(gosnmp.SnmpPDU{Name: string(root), Type: gosnmp.NoSuchObject}, num(2))}, 0, model.Partial},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := script(t, tc.packets...)
			r.v1, r.bulk = tc.v1, tc.repetitions
			n := 0
			obs, err := r.Walk(t.Context(), root, func(model.Index, model.Value) error { n++; return nil })
			if n != tc.rows || obs.Completion != tc.want || tc.want == model.Partial && !errors.Is(err, model.ErrMalformed) || tc.want == model.Complete && err != nil {
				t.Fatalf("rows=%d observation=%v err=%v", n, obs, err)
			}
		})
	}
}

func TestBulkBeyondSubtree(t *testing.T) {
	t.Parallel()
	next := gosnmp.SnmpPDU{Name: ".1.3.6.1.2.1.2.2.1.2.1", Type: gosnmp.Integer, Value: 3}
	later := gosnmp.SnmpPDU{Name: ".1.3.6.1.2.1.2.2.1.2.2", Type: gosnmp.Integer, Value: 4}
	end := endAt(later.Name)
	for _, tc := range []struct {
		name string
		p    *gosnmp.SnmpPacket
		rows int
		want model.Completion
	}{
		{"outside rows at limit", response(num(1), next, later), 1, model.Complete},
		{"outside repeated end", response(num(1), next, later, end, end), 1, model.Complete},
		{"empty column", response(next, later, end), 0, model.Complete},
		{"returns to subtree", response(num(1), next, num(2)), 1, model.Partial},
		{"stale end", response(num(1), next, endAt(num(1).Name)), 1, model.Partial},
		{"repeat successor", response(num(1), next, next), 1, model.Partial},
		{"decreasing successor", response(num(1), later, next), 1, model.Partial},
		{"invalid successor", response(num(1), next, gosnmp.SnmpPDU{Name: "bad"}), 1, model.Partial},
		{"unrelated exception", response(next, gosnmp.SnmpPDU{Name: next.Name, Type: gosnmp.NoSuchObject}), 0, model.Partial},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := script(t, tc.p)
			r.limit = 1
			seen := 0
			obs, err := r.Walk(t.Context(), root, func(index model.Index, _ model.Value) error {
				if index != "1" {
					t.Errorf("unexpected index %q", index)
				}
				seen++
				return nil
			})
			if seen != tc.rows || obs.Completion != tc.want || errors.Is(err, ErrBudgetExceeded) {
				t.Fatalf("rows=%d completion=%v err=%v", seen, obs.Completion, err)
			}
			if tc.want == model.Partial && (!errors.Is(err, model.ErrMalformed) || CanRetryBulk(err)) || tc.want == model.Complete && err != nil {
				t.Fatalf("completion=%v err=%v", obs.Completion, err)
			}
		})
	}
}
