package driver

import (
	"context"
	"errors"

	"github.com/gatework/snmp/internal/model"
	"github.com/gatework/snmp/internal/query"
)

// AccessVLAN keeps the independent Q-BRIDGE configuration facts. Static
// membership says nothing about the current forwarding or spanning tree state.
type AccessVLAN struct {
	Interface                    IfIndex
	VLAN                         model.VLANID
	Port                         Field[BridgePort]
	PVID                         Field[VLANIndex]
	StaticEgress, StaticUntagged Field[bool]
}

// AccessVLAN requires a complete, unique reverse bridge mapping before
// selecting any PVID or bitmap bit. No change policy or writer is involved.
func (c *Client) AccessVLAN(ctx context.Context, id IfIndex, vid model.VLANID) (Sample[AccessVLAN], error) {
	var out Sample[AccessVLAN]
	if !portNumber(uint32(id)) || vid == 0 || vid > 4094 {
		return out, ErrMalformed
	}
	ctx = c.Observation(ctx)
	row := &out.Data
	row.Interface, row.VLAN = id, vid
	mapping, err := query.ReadLeaf(ctx, c.reader, c.Directory, dot1dBasePortIfIndex, query.Selection{})
	out.Completion, out.ObservedAt = mapping.Completion, mapping.ObservedAt
	if err != nil {
		return out, err
	}
	if mapping.Completion != Complete {
		return out, ErrIncomplete
	}
	row.Port, err = uniqueBridgePort(mapping.Data, id)
	if err != nil {
		if row.Port.State != Absent {
			out.Completion = Partial
		}
		return out, err
	}
	value, e1 := c.accessCell(ctx, dot1qPvid, uint32(row.Port.Value))
	row.PVID.State = value.State
	if value.State == Present {
		n, e := unsigned32(value.Value)
		if e != nil || n == 0 {
			row.PVID.State = Invalid
			e1 = ErrMalformed
		} else {
			row.PVID.Value = VLANIndex(n)
		}
	}
	var e2, e3 error
	row.StaticEgress, e2 = c.staticMember(ctx, dot1qVLANStaticEgressPorts, vid, row.Port.Value)
	row.StaticUntagged, e3 = c.staticMember(ctx, dot1qVLANStaticUntaggedPorts, vid, row.Port.Value)
	if row.StaticUntagged.Value && row.StaticEgress.State == Present && !row.StaticEgress.Value {
		e3 = ErrMalformed
	}
	if err = errors.Join(e1, e2, e3); err != nil {
		out.Completion = Partial
		err = errors.Join(ErrIncomplete, err)
	}
	return out, err
}

func uniqueBridgePort(rows map[Index]Field[Value], id IfIndex) (Field[BridgePort], error) {
	var found BridgePort
	for k, v := range rows {
		n, err := unsigned32(v.Value)
		if v.State != Present || err != nil {
			return Field[BridgePort]{State: Invalid}, ErrMalformed
		}
		if n != uint32(id) {
			continue
		}
		parts, err := indexParts(k, 1)
		if err != nil || parts[0] == 0 || found != 0 {
			return Field[BridgePort]{State: Invalid}, ErrMalformed
		}
		found = BridgePort(parts[0])
	}
	if found == 0 {
		return Field[BridgePort]{State: Absent}, ErrMissing
	}
	return Field[BridgePort]{State: Present, Value: found}, nil
}

func (c *Client) accessCell(ctx context.Context, sym Symbol, n uint32) (Field[Value], error) {
	key := numberKey(n)
	s, err := query.ReadLeaf(ctx, c.reader, c.Directory, sym, query.Selection{Exact: key})
	return s.Data[key], err
}

func (c *Client) staticMember(ctx context.Context, sym Symbol, vid model.VLANID, port BridgePort) (Field[bool], error) {
	v, err := c.accessCell(ctx, sym, uint32(vid))
	if err != nil || v.State != Present {
		return Field[bool]{State: v.State}, err
	}
	bit := port - 1
	if int(bit/8) >= len(v.Value.Bytes) {
		return Field[bool]{State: Invalid}, ErrMalformed
	}
	return Field[bool]{State: Present, Value: v.Value.Bytes[bit/8]&(0x80>>(bit%8)) != 0}, nil
}
