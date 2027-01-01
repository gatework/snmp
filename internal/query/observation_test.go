package query

import (
	"context"
	"errors"
	"testing"

	"github.com/gatework/snmp/internal/collect"
	"github.com/gatework/snmp/internal/model"
	"github.com/gatework/snmp/internal/protocol"
	"github.com/gatework/snmp/internal/schema"
)

type lateScalar struct {
	model.Reader
	cancel context.CancelFunc
	fail   error
	reads  int
}

func (r *lateScalar) Read(context.Context, model.OID) (model.Value, error) {
	r.reads++
	r.cancel()
	return model.Value{Kind: model.Octets, Bytes: []byte("edge")}, r.fail
}

func TestScalarCancellationCannotEstablishPresence(t *testing.T) {
	t.Parallel()
	const name = "SNMPv2-MIB::sysName"
	spec := Scalar[string]{Symbol: name, Decode: func(v model.Value) (string, error) { return string(v.Bytes), nil }}
	for _, fail := range []error{nil, model.ErrMissing, model.ErrUnsupported} {
		ctx, cancel := context.WithCancel(t.Context())
		r := &lateScalar{cancel: cancel, fail: fail}
		for range 2 {
			field, err := Get(ctx, r, schema.Catalog{}, spec)
			if !errors.Is(err, context.Canceled) || field.State != model.Unknown || r.reads != 1 {
				t.Errorf("fail=%v after cancel got %v, %v in %d reads", fail, field, err, r.reads)
			}
		}
		cancel()
	}
}

type restartedColumn struct {
	model.Reader
	bulk, next int
}

func (*restartedColumn) CanRestart(model.OID) bool { return true }

func (r *restartedColumn) Walk(_ context.Context, _ model.OID, yield func(model.Index, model.Value) error) (model.Observation, error) {
	r.bulk++
	if r.bulk == 1 {
		return model.Observation{Completion: model.Partial}, protocol.ErrRequestTimeout
	}
	return model.Observation{Completion: model.Complete}, yield("7", model.Value{Kind: model.Octets, Bytes: []byte("later")})
}

func (r *restartedColumn) WalkNext(_ context.Context, _ model.OID, yield func(model.Index, model.Value) error) (model.Observation, error) {
	r.next++
	return model.Observation{Completion: model.Complete}, yield("7", model.Value{Kind: model.Octets, Bytes: []byte("first")})
}

func TestRestartSharesLogicalObservation(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	r := new(restartedColumn)
	op := collect.New(r).Begin(ctx, nil)
	op.ShareColumns()
	got, err := ReadLeaf(ctx, op, schema.Catalog{}, dynIfName, Selection{})
	if err != nil || string(got.Data["7"].Value.Bytes) != "first" || got.Completion != model.Complete {
		t.Fatal(got, err)
	}
	got.Data["7"].Value.Bytes[0] = 'x'
	read := func(op *collect.Operation, expected string) {
		t.Helper()
		col := Column[string]{Symbol: dynIfName, Decode: func(v model.Value) (string, error) { return string(v.Bytes), nil }}
		s, err := ReadColumn(ctx, op, schema.Catalog{}, col)
		if err != nil || s.Data["7"].Value != expected || s.Completion != model.Complete {
			t.Fatalf("wanted %s, got %v %v after %d bulk and %d next", expected, s, err, r.bulk, r.next)
		}
	}
	read(op, "first")
	root, err := (schema.Catalog{}).Resolve(dynIfName)
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if _, err := op.WalkNext(ctx, root, func(model.Index, model.Value) error { return nil }); err != nil {
			t.Fatal(err)
		}
	}
	read(op.Fresh(), "later")
	if r.bulk != 2 || r.next != 2 {
		t.Fatal(r)
	}
}

type lateColumn struct {
	model.Reader
	cancel context.CancelFunc
	walks  int
}

func (r *lateColumn) Walk(_ context.Context, _ model.OID, yield func(model.Index, model.Value) error) (model.Observation, error) {
	r.walks++
	v := model.Value{Kind: model.Octets, Bytes: []byte("eth")}
	if err := yield("1", v); err != nil {
		return model.Observation{Completion: model.Partial}, err
	}
	r.cancel()
	_ = yield("2", v)
	return model.Observation{Completion: model.Complete}, nil
}

func TestCanceledColumnIgnoresLateRows(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	r := &lateColumn{cancel: cancel}
	col := Column[string]{Symbol: dynIfName, Decode: func(v model.Value) (string, error) { return string(v.Bytes), nil }}
	got, err := ReadColumn(ctx, r, schema.Catalog{}, col)
	if !errors.Is(err, context.Canceled) || got.Completion != model.Partial || len(got.Data) != 1 || got.Data["1"].State != model.Present {
		t.Errorf("canceled mid-walk: %v %v", got, err)
	}
	got, err = ReadColumn(ctx, r, schema.Catalog{}, col)
	if !errors.Is(err, context.Canceled) || len(got.Data) != 0 || r.walks != 1 {
		t.Errorf("canceled before walk: %v %v after %d walks", got, err, r.walks)
	}
}
