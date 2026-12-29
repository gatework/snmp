package driver

import (
	"context"

	"github.com/gatework/snmp/internal/collect"
	"github.com/gatework/snmp/internal/protocol"
	"github.com/gatework/snmp/internal/query"
	"github.com/gatework/snmp/internal/schema"
)

// Only the read side sees a client's extensions. The session used for
// preconditions, writes and verification has no rule or catalog overrides.
type readSession struct {
	*collect.Session
	dir *schema.Catalog
}

func (r readSession) ReadCatalog() schema.Catalog { return *r.dir }

func (r clientReader) ReadCatalog() schema.Catalog { return r.client.Directory }

func (t *projection) directory() schema.Catalog { return schema.ForReader(t.reader) }

// ReadOperation retains the active collection and its directory.
func (c *Client) ReadOperation(ctx context.Context) BoundOperation {
	_, op := c.session.Bind(c.operation(ctx))
	return BoundOperation{op, c.Directory}
}

// BoundOperation keeps an observation's schema alongside its raw reader.
type BoundOperation struct {
	*collect.Operation
	directory schema.Catalog
}

// ReadCatalog identifies the immutable definitions selected for this operation.
func (op BoundOperation) ReadCatalog() schema.Catalog { return op.directory }

// typedColumn checks an observed BER tag against the column's SMI type
// before a domain decoder can erase the distinction between, for example,
// a state enumeration and Counter32. Readers with no wire metadata continue
// to rely on the domain decoder. Resolve the wire type once per walk.
func typedColumn[T any](dir schema.Catalog, sym Symbol, decode query.Decoder[T]) query.Column[T] {
	obj, _ := dir.Lookup(sym)
	wire, supported := protocol.LookupWireType(obj.Type)
	return query.Column[T]{Symbol: sym, Decode: func(v Value) (T, error) {
		if v.BERType != 0 && (!supported || !wire.Accepts(v)) {
			var zero T
			return zero, ErrMalformed
		}
		return decode(v)
	}}
}

func copyCell(v Value) (Value, error) { return v.Clone(), nil }
