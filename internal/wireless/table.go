package wireless

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/gatework/snmp/internal/model"
	"github.com/gatework/snmp/internal/query"
	"github.com/gatework/snmp/internal/schema"
)

// Source is a read-only observation with a stable sampling time.
type Source interface {
	model.Reader
	SnapshotTime() time.Time
}

// A sparse table can have measurements for a station even if its byte counters
// are missing. Collect the union of keys, with coverage recorded per column.
type table struct {
	reader   model.Reader
	keys     map[model.Index]struct{}
	observed bool
	issue    error
}

func newTable(reader model.Reader) *table {
	return &table{reader: reader, keys: make(map[model.Index]struct{})}
}

type column[T any] model.Sample[map[model.Index]model.Field[T]]

func (c column[T]) at(k model.Index) model.Field[T] {
	if f, ok := c.Data[k]; ok {
		return f
	}
	if c.Completion == model.Complete {
		return model.Field[T]{State: model.Absent}
	}
	return model.Field[T]{}
}

func readCells[T any](ctx context.Context, t *table, sym model.Symbol, decode query.Decoder[T]) column[T] {
	if sym == "" {
		return column[T]{}
	}
	if err := ctx.Err(); err != nil {
		t.add(err)
		return column[T]{}
	}
	col, err := query.ReadColumn(ctx, t.reader, schema.ForReader(t.reader), query.Column[T]{Symbol: sym, Decode: decode})
	if err != nil && !model.Only(err, model.ErrUnsupported) {
		t.add(fmt.Errorf("%s: %w", sym, err))
	}
	if col.Completion == model.Complete || col.Completion == model.Partial {
		t.observed = true
	}
	for k := range col.Data {
		t.keys[k] = struct{}{}
	}
	return column[T](col)
}

func (t *table) add(err error) {
	if err != nil {
		t.issue = errors.Join(t.issue, err)
	}
}

func (t *table) status() (model.Completion, error) {
	if t.issue != nil {
		return model.Partial, errors.Join(model.ErrIncomplete, t.issue)
	}
	if !t.observed {
		return model.Unsupported, model.ErrUnsupported
	}
	return model.Complete, nil
}

func (t *table) indices() []model.Index {
	return slices.SortedFunc(maps.Keys(t.keys), func(a, b model.Index) int {
		return model.CompareArcs(string(a), string(b))
	})
}
