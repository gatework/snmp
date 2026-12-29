package query

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/gatework/snmp/internal/model"
)

func TestInstanceArcLimitIncludesColumnRoot(t *testing.T) {
	t.Parallel()
	root := model.OID("1.3" + strings.Repeat(".0", 125))
	spec := Column[uint64]{Symbol: "test", Decode: Uint64}
	walk := func(_ context.Context, _ model.OID, yield func(model.Index, model.Value) error) (model.Observation, error) {
		for _, idx := range []model.Index{"1", "1.1"} {
			if err := yield(idx, model.Value{Kind: model.Unsigned, Uint: 1}); err != nil {
				return model.Observation{Completion: model.Partial}, err
			}
		}
		return model.Observation{Completion: model.Complete}, nil
	}
	col, _, err := spec.bind(root, nil).walk(t.Context(), walk)
	if !errors.Is(err, model.ErrMalformed) || col.Completion != model.Partial || len(col.Data) != 1 || col.Data["1"].State != model.Present {
		t.Fatal(col, err)
	}
}

func TestInvalidLayoutPreservesLaterRowsAndOrder(t *testing.T) {
	check := func(i model.Index) error {
		if i == "2.3" {
			return model.ErrMalformed
		}
		return nil
	}
	for _, last := range []model.Index{"3", "2.2"} {
		walk := func(_ context.Context, _ model.OID, yield func(model.Index, model.Value) error) (model.Observation, error) {
			for _, i := range []model.Index{"1", "2.3", last} {
				if err := yield(i, model.Value{Kind: model.Unsigned, Uint: 7}); err != nil {
					return model.Observation{Completion: model.Partial}, err
				}
			}
			return model.Observation{Completion: model.Complete}, nil
		}
		col, retry, err := (Column[uint64]{Symbol: "counter", Decode: Uint64}).bind("1.3", check).walk(t.Context(), walk)
		_, invalid := col.Data["2.3"]
		if retry || !errors.Is(err, model.ErrMalformed) || !errors.Is(err, model.ErrIncomplete) || col.Completion != model.Partial || invalid || col.Data["1"].Value != 7 || (col.Data[last].State == model.Present) != (last == "3") {
			t.Fatal(last, col, retry, err)
		}
	}
}
