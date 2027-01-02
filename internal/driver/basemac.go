package driver

import (
	"context"
	"errors"
	"net"

	"github.com/gatework/snmp/internal/catalog"
	"github.com/gatework/snmp/internal/model"
	"github.com/gatework/snmp/internal/query"
)

type baseMACReader struct {
	client *Client
	class  string
	issue  error
}

// BaseMAC reports only verified six-octet addresses.
func (c *Client) BaseMAC(ctx context.Context) (Sample[Field[net.HardwareAddr]], error) {
	ctx = c.operation(ctx)
	r := baseMACReader{client: c, class: c.Provider(ctx, "inventory")}
	out := Sample[Field[net.HardwareAddr]]{ObservedAt: c.session.SnapshotTime()}
	if err := c.CheckOpen(ctx); err != nil {
		return out, err
	}
	addr := r.address(ctx)
	if model.Only(r.issue, ErrUnsupported) {
		out.Completion = Unsupported
		return out, r.issue
	}
	if r.issue != nil {
		out.Completion = Partial
		if errors.Is(r.issue, ErrMalformed) {
			out.Data.State = Invalid
		}
		return out, errors.Join(ErrIncomplete, r.issue)
	}
	out.Completion = Complete
	out.Data.State = Absent
	if addr != nil {
		out.Data = Field[net.HardwareAddr]{State: Present, Value: addr}
	}
	return out, nil
}

func (r *baseMACReader) address(ctx context.Context) net.HardwareAddr {
	owner := r.class
	switch owner {
	case "layer3.arubainstant":
		return r.instantMAC(ctx)
	case "layer2.mikrotikswos":
		return r.chassis(ctx, "layer3.mikrotik")
	case "layer2.aerohive":
		return r.aerohive(ctx)
	case "layer1.s3000", "layer1.bayhub", "layer2.baystack", "layer2.centillion", "layer2.n2270", "layer3.n1600", "layer3.passport", "sonmp":
		return r.topology(ctx, owner)
	case "layer2.allied", "layer2.nap222x", "layer3.contivity", "layer2.hirschmann", "layer2.ubiquiti":
		return r.interfaceMAC(ctx, owner)
	case "layer2.exinda":
		return r.exinda(ctx)
	case "layer2.tplink", "layer3.arubacx", "layer3.dell":
		return r.bridge(ctx, owner)
	case "layer3.huawei", "layer3.scalance", "layer3.whiterabbit":
		return r.binary(r.scalar(ctx, "b_mac"))
	case "layer3.cambium":
		v := r.scalar(ctx, "cambium_lan_mac")
		if s := string(v.Bytes); s != "" && s != "0" {
			return r.parseMAC(s)
		}
		return r.binary(r.scalar(ctx, "mac"))
	case "layer3.sonic", "layer3.mikrotik", "layer3.fortinet":
		return r.chassis(ctx, owner)
	default:
		return r.binary(r.scalar(ctx, "mac"))
	}
}

// A failed read invalidates selection. Only an observed absence or a
// vendor-defined sentinel can authorize falling back to another source.
func (r *baseMACReader) scalar(ctx context.Context, key string) Value {
	if r.issue != nil {
		return Value{}
	}
	b, ok := catalog.LookupIn(r.class, key, r.client.Directory)
	if !ok || !b.Readable() || b.Column {
		r.issue = ErrUnsupported
		return Value{}
	}
	instance := query.Instance{OID: OID(b.OID), Type: b.Type}
	raw, err := instance.Read(ctx, r.client.reader, copyCell)
	if err != nil {
		r.issue = err
		return Value{}
	}
	if raw.State == Absent {
		return Value{}
	}
	v := raw.Value
	if b.Type == "OCTETSTR" && v.Kind != Octets || b.Type == "INTEGER" && v.Kind != Integer && v.Kind != Unsigned || b.Type == "OBJECTID" && v.Kind != ObjectID {
		r.issue = ErrMalformed
		return Value{}
	}
	return v
}

func (r *baseMACReader) column(ctx context.Context, key string) map[Index]Field[Value] {
	if r.issue != nil {
		return nil
	}
	b, ok := catalog.LookupIn(r.class, key, r.client.Directory)
	if !ok || !b.Readable() || !b.Column {
		r.issue = ErrUnsupported
		return nil
	}
	col, err := query.ReadColumn(ctx, r.client.reader, r.client.Directory, query.Column[Value]{Symbol: Symbol(b.Symbol), Decode: copyCell})
	if err != nil {
		r.issue = err
		return nil
	}
	return col.Data
}

func (r *baseMACReader) binary(v Value) net.HardwareAddr {
	if v.Kind == UnknownKind || v.Kind == Octets && len(v.Bytes) == 0 {
		return nil
	}
	m, err := MAC(v)
	if err != nil {
		r.issue = err
		return nil
	}
	return m
}

func (r *baseMACReader) parseMAC(text string) net.HardwareAddr {
	if text == "" {
		return nil
	}
	addr, err := net.ParseMAC(text)
	if err != nil || len(addr) != 6 {
		r.issue = ErrMalformed
		return nil
	}
	return addr
}
