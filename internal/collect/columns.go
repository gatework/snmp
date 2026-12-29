package collect

import (
	"context"
	"errors"
	"sync"

	"github.com/gatework/snmp/internal/model"
)

// Only complete observations may satisfy another join. Column keys are scoped
// to the source session, current operation and transport traversal mode.
type columnKey struct {
	root model.OID
	next bool
}

type cell struct {
	index model.Index
	value model.Value
}

type column struct {
	rows []cell
	obs  model.Observation
}

type columns struct {
	mu   sync.Mutex
	size int
	data map[columnKey]column
}

// Shared enables bounded column caching for multi-table observations.
func (s *Session) Shared(ctx context.Context) context.Context {
	ctx, op := s.Bind(ctx)
	op.ShareColumns()
	return ctx
}

// ShareColumns enables caching complete columns for joins within an operation.
func (o *Operation) ShareColumns() {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.columns == nil {
		o.columns = &columns{data: make(map[columnKey]column)}
	}
}

func (o *Operation) columnCache() *columns {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.columns
}

const columnBudget = 8 << 20

type walkFunc func(context.Context, model.OID, func(model.Index, model.Value) error) (model.Observation, error)

func (c *columns) walk(ctx context.Context, key columnKey, read walkFunc, yield func(model.Index, model.Value) error) (model.Observation, error) {
	c.mu.Lock()
	hit, ok := c.data[key]
	remaining := columnBudget - c.size
	c.mu.Unlock()
	if ok {
		return hit.replay(ctx, yield)
	}
	size := 128
	var rows []cell
	var interrupted error
	obs, err := read(ctx, key.root, func(k model.Index, v model.Value) error {
		if interrupted != nil {
			return interrupted
		}
		if size <= remaining {
			size += len(k) + len(v.Bytes) + len(v.OID) + 128
			if size <= remaining {
				rows = append(rows, cell{k, v.Clone()})
			} else {
				rows = nil
			}
		}
		interrupted = yield(k, v)
		return interrupted
	})
	// A source that accidentally ignores a callback failure must not make
	// its truncated column reusable by later projections.
	if interrupted != nil || ctx.Err() != nil {
		obs.Completion = model.Partial
		if !errors.Is(err, interrupted) {
			err = errors.Join(err, interrupted)
		}
		if ctx.Err() != nil && !errors.Is(err, ctx.Err()) {
			err = errors.Join(err, ctx.Err())
		}
		return obs, err
	}
	if err == nil && obs.Completion == model.Complete && size <= remaining {
		c.mu.Lock()
		if _, exists := c.data[key]; !exists && c.size+size <= columnBudget {
			c.data[key] = column{rows, obs}
			c.size += size
		}
		c.mu.Unlock()
	}
	return obs, err
}

func (c column) replay(ctx context.Context, yield func(model.Index, model.Value) error) (model.Observation, error) {
	for _, row := range c.rows {
		err := ctx.Err()
		if err == nil {
			err = yield(row.index, row.value.Clone())
		}
		if err != nil {
			c.obs.Completion = model.Partial
			return c.obs, err
		}
	}
	if err := ctx.Err(); err != nil {
		c.obs.Completion = model.Partial
		return c.obs, err
	}
	return c.obs, nil
}
