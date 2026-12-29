package query

import (
	"context"
	"errors"
	"testing"

	"github.com/gatework/snmp/internal/collect"
	"github.com/gatework/snmp/internal/model"
	"github.com/gatework/snmp/internal/protocol"
	"github.com/gatework/snmp/internal/replay"
	"github.com/gatework/snmp/internal/schema"
)

type limitedReplay struct {
	*replay.Replay
	limit    int
	failure  error
	restarts int
}

func (l *limitedReplay) ColumnLimit() int          { return l.limit }
func (l *limitedReplay) CanRestart(model.OID) bool { return l.failure != nil }
func (l *limitedReplay) Walk(ctx context.Context, root model.OID, yield func(model.Index, model.Value) error) (model.Observation, error) {
	if l.failure != nil {
		return model.Observation{Completion: model.Partial}, l.failure
	}
	return l.Replay.Walk(ctx, root, yield)
}
func (l *limitedReplay) WalkNext(ctx context.Context, root model.OID, yield func(model.Index, model.Value) error) (model.Observation, error) {
	l.restarts++
	return l.Replay.Walk(ctx, root, yield)
}

func TestImpliedPrefixSharesRowBudget(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name                          string
		first, child, cached, restart bool
	}{
		{"exact and child", true, true, false, false},
		{"only exact", true, false, false, false},
		{"only child", false, true, false, false},
		{"cached walk", true, true, true, false},
		{"GETNEXT restart", true, true, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			values := map[model.Index]model.Value{"3.65": {Kind: model.Integer, Int: 1}}
			if tc.first {
				values["2"] = model.Value{Kind: model.Integer, Int: 2}
			}
			if tc.child {
				values["2.65"] = model.Value{Kind: model.Integer, Int: 3}
			}
			source := &limitedReplay{Replay: dynamicReplay(t, dynLog, values, model.Complete), limit: 1}
			if tc.restart {
				source.failure = protocol.ErrTransport
			}
			op := collect.New(source).Begin(t.Context(), nil)
			if tc.cached {
				op.ShareColumns()
				oid, e := (schema.Catalog{}).Resolve(dynLog)
				if e != nil {
					t.Fatal(e)
				}
				if _, e = op.Walk(t.Context(), oid+".2", func(model.Index, model.Value) error { return nil }); e != nil {
					t.Fatal(e)
				}
			}
			got, err := ReadLeaf(t.Context(), op, schema.Catalog{}, dynLog, Selection{Prefix: "2"})
			if tc.first && tc.child {
				if got.Completion != model.Partial || !errors.Is(err, protocol.ErrBudgetExceeded) || !errors.Is(err, model.ErrIncomplete) {
					t.Fatal(got, err)
				}
			} else if err != nil || got.Completion != model.Complete {
				t.Fatal(got, err)
			}
			if len(got.Data) != 1 || (got.Data["2"].State == model.Present) != tc.first || (source.restarts == 1) != tc.restart {
				t.Fatal(got, source.restarts)
			}
		})
	}
}

func TestTerminalRejectionStopsRestart(t *testing.T) {
	t.Parallel()
	values := map[model.Index]model.Value{"2": {Kind: model.Integer, Int: 2}, "2.65": {Kind: model.Integer, Int: 3}}
	source := &limitedReplay{
		Replay:  dynamicReplay(t, dynLog, values, model.Complete),
		limit:   2,
		failure: errors.Join(protocol.ErrTransport, protocol.ErrProtocolRejected),
	}
	op := collect.New(source).Begin(t.Context(), nil)
	got, err := ReadLeaf(t.Context(), op, schema.Catalog{}, dynLog, Selection{Prefix: "2"})
	if got.Completion != model.Partial || !errors.Is(err, protocol.ErrProtocolRejected) || !errors.Is(err, model.ErrIncomplete) {
		t.Fatal(got, err)
	}
	if len(got.Data) != 1 || got.Data["2"].State != model.Present || source.restarts != 0 {
		t.Fatal(got, source.restarts)
	}
}
