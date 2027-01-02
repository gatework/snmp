package driver

import (
	"context"
	"errors"

	"github.com/gatework/snmp/internal/model"
	"github.com/gatework/snmp/internal/query"
	"github.com/gatework/snmp/internal/schema"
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
	pvid, port, e1 := c.standardPVID(ctx, id)
	out.Completion, out.ObservedAt = pvid.Completion, pvid.ObservedAt
	row.PVID, row.Port = pvid.Data.PVID, port
	if port.State != Present {
		if port.State == Absent {
			return out, ErrMissing
		}
		return out, e1
	}
	// A zero-based bridge index has no corresponding Q-BRIDGE PortList
	// bit. Retain the PVID without inventing a static membership.
	if port.Value == 0 {
		out.Completion = Partial
		return out, errors.Join(ErrIncomplete, e1)
	}
	var e2, e3 error
	row.StaticEgress, e2 = c.staticMember(ctx, dot1qVLANStaticEgressPorts, vid, row.Port.Value)
	row.StaticUntagged, e3 = c.staticMember(ctx, dot1qVLANStaticUntaggedPorts, vid, row.Port.Value)
	if row.StaticUntagged.Value && row.StaticEgress.State == Present && !row.StaticEgress.Value {
		e3 = ErrMalformed
	}
	err := errors.Join(e1, e2, e3)
	if err != nil {
		out.Completion = Partial
		err = errors.Join(ErrIncomplete, err)
	}
	return out, err
}

func (c *Client) accessCell(ctx context.Context, sym Symbol, n uint32) (Field[Value], error) {
	if n == 0 && sym == dot1qPvid && c.strategy(ctx).switching.platform == "layer3.sonic" {
		// Only the read strategy can produce a verified zero bridge port.
		// Bind the catalogued object and preserve its normal wire validation.
		obj, ok := c.Directory.Lookup(sym)
		if !ok || !obj.Column || !schema.Readable(obj) {
			return Field[Value]{}, ErrUnsupported
		}
		return query.Instance{OID: OID(obj.OID) + ".0", Type: obj.Type}.Read(ctx, c.reader, copyCell)
	}
	key := numberKey(n)
	s, err := query.ReadLeaf(ctx, c.reader, c.Directory, sym, query.Selection{Exact: key})
	return s.Data[key], err
}

func (c *Client) staticMember(ctx context.Context, sym Symbol, vid model.VLANID, port BridgePort) (Field[bool], error) {
	v, err := c.accessCell(ctx, sym, uint32(vid))
	if err != nil || v.State != Present {
		return Field[bool]{State: v.State}, err
	}
	if c.strategy(ctx).switching.platform == "layer3.sonic" && sonicHexList.Match(v.Value.Bytes) {
		return Field[bool]{State: Invalid}, ErrMalformed
	}
	bit := port - 1
	if int(bit/8) >= len(v.Value.Bytes) {
		return Field[bool]{State: Invalid}, ErrMalformed
	}
	return Field[bool]{State: Present, Value: v.Value.Bytes[bit/8]&(0x80>>(bit%8)) != 0}, nil
}
