package driver

import (
	"context"
	"encoding/binary"
	"net/netip"
	"strings"

	"github.com/gatework/snmp/internal/routing"
)

// InetAddress is an RFC 4001 address with an optional numeric zone.
// AddressType preserves the distinction between an absent and a zero zone.
type InetAddress = routing.InetAddress

// ParseInetAddress decodes type.length.address[.zone] in network byte order.
func ParseInetAddress(idx Index) (InetAddress, error) { return parseAddress(idx, false) }

func parseAddress(idx Index, implied bool) (InetAddress, error) {
	var res InetAddress
	if len(idx) > 100 {
		return res, ErrMalformed
	}
	arcs, err := indexParts(idx, strings.Count(string(idx), ".")+1)
	if err != nil || len(arcs) < 5 || arcs[0] < 1 || arcs[0] > 4 {
		return res, ErrMalformed
	}
	n := 4
	if arcs[0]%2 == 0 {
		n = 16
	}
	size := n
	data := arcs[1:]
	if !implied {
		if arcs[0] > 2 {
			size += 4
		}
		if int(arcs[1]) != size {
			return res, ErrMalformed
		}
		data = arcs[2:]
	}
	if len(data) != size {
		return res, ErrMalformed
	}
	var buf [20]byte
	for i, a := range data {
		if a > 255 {
			return res, ErrMalformed
		}
		buf[i] = byte(a)
	}
	res.AddressType = uint8(arcs[0])
	res.Address, _ = netip.AddrFromSlice(buf[:n])
	if size != n {
		res.Zone = binary.BigEndian.Uint32(buf[n:])
	}
	return res, nil
}

// RoutingPeers retains the complete adjacency index, including protocol instance.
func (c *Client) RoutingPeers(ctx context.Context, eigrp bool) (Sample[map[Index]netip.Addr], error) {
	ctx = c.Observation(ctx)
	out := Sample[map[Index]netip.Addr]{ObservedAt: c.session.SnapshotTime(), Completion: Unsupported}
	class := c.Provider(ctx, "routing")

	key := "isis_adj"
	if eigrp {
		key = "c_eigrp_peers"
	}
	b, ok := c.lookupBinding(class, key)
	if !ok || !b.Column || !b.Readable() {
		return out, ErrUnsupported
	}
	rows, err := c.strategyColumn(ctx, Symbol(b.Symbol))
	out.Completion = rows.Completion
	if err != nil && rows.Completion == Unsupported {
		return out, err
	}
	var types map[Index]Field[Value]
	if eigrp {
		t, e := c.strategyColumn(ctx, "CISCO-EIGRP-MIB::cEigrpPeerAddrType")
		if e != nil {
			out.Completion = t.Completion
			return out, e
		}
		types = t.Data
	}
	out.Data = make(map[Index]netip.Addr)
	for k, v := range rows.Data {
		if v.State != Present {
			continue
		}
		data := v.Value.Bytes
		if eigrp {
			typ, e := unsigned32(types[k].Value)
			if types[k].State != Present || e != nil {
				continue
			}
			if ip, e := netip.ParseAddr(string(data)); e == nil {
				out.Data[k] = ip
				continue
			}
			if !(typ == 1 && len(data) == 4 || typ == 2 && len(data) == 16) {
				continue
			}
		}
		if ip, ok := netip.AddrFromSlice(data); ok {
			out.Data[k] = ip
		}
	}
	return out, err
}
