package driver

import (
	"context"

	"github.com/gatework/snmp/internal/query"
)

// SONiC agents may report the row index minus one in the ifIndex cell.
// ifDescr is a separate, readable source indexed by the true interface ID.
// This exception belongs to the ports provider, never to IF-MIB or SET.
func portIdentitySource(provider string) Symbol {
	if provider == "layer3.sonic" {
		return ifDescr
	}
	return ifIndex
}

func (c *Client) readPortIdentity(ctx context.Context, sel query.Selection, id IfIndex) (Field[uint32], Field[string], error) {
	if c.strategy(ctx).portIdentity == ifDescr {
		desc, err := sel.ReadInstance(ctx, c.reader, c.Directory, query.Column[string]{Symbol: ifDescr, Decode: identityDescription})
		return Field[uint32]{State: desc.State, Value: uint32(id)}, desc, err
	}
	idx, err := sel.ReadInstance(ctx, c.reader, c.Directory, query.Column[uint32]{Symbol: ifIndex, Decode: unsigned32})
	return idx, Field[string]{}, err
}

func (c *Client) portIdentities(ctx context.Context) (numberColumn, map[Index]Field[string], error) {
	if c.strategy(ctx).portIdentity == ifIndex {
		ids, err := query.ReadColumn(ctx, c.reader, c.Directory, query.Column[uint32]{Symbol: ifIndex, Decode: unsigned32})
		return ids, nil, err
	}
	desc, err := query.ReadColumn(ctx, c.reader, c.Directory, query.Column[string]{Symbol: ifDescr, Decode: identityDescription})
	ids := numberColumn{ObservedAt: desc.ObservedAt, Completion: desc.Completion, Data: make(map[Index]Field[uint32], len(desc.Data))}
	for key, field := range desc.Data {
		id, _ := ParseIfIndex(key) // InterfacesWithKeys rejects malformed keys before emitting rows.
		ids.Data[key] = Field[uint32]{State: field.State, Value: uint32(id)}
	}
	return ids, desc.Data, err
}

func portKey(source Symbol, key Index, raw Field[Value]) (IfIndex, bool) {
	id, err := ParseIfIndex(key)
	if err != nil || raw.State != Present {
		return 0, false
	}
	if source == ifDescr {
		_, err = identityDescription(raw.Value)
		return id, err == nil
	}
	n, err := unsigned32(raw.Value)
	return id, err == nil && n == uint32(id)
}

// IF-MIB defines ifDescr as DisplayString (SIZE (0..255)). Use the same
// length bound as ReadLeaf when this value is evidence for an interface.
func identityDescription(v Value) (string, error) {
	if len(v.Bytes) > 255 {
		return "", ErrMalformed
	}
	return query.RawText(v)
}
