package driver

import (
	"context"
	"encoding/binary"
	"math"
	"net/netip"
	"time"

	"github.com/gatework/snmp/internal/routing"
)

const (
	bgpPeer  Symbol = "BGP4-MIB::bgpPeer"
	cbgpPeer Symbol = "CISCO-BGP4-MIB::cbgpPeer2"
)

// BGPPeers projects exactly one table. Its state column selects both the
// peer set and the index layout for every other column.
func (c *Client) BGPPeers(ctx context.Context) (Sample[[]routing.BGPPeer], error) {
	if err := c.CheckOpen(ctx); err != nil {
		return Sample[[]routing.BGPPeer]{}, err
	}
	ctx = c.Observation(ctx)
	var t *projection
	if ciscoRouting(c.Provider(ctx, "routing")) {
		t = project(ctx, c.reader, cbgpPeer+"State", bgpPeer+"State")
	} else {
		t = project(ctx, c.reader, bgpPeer+"State")
	}
	base, identifier := bgpPeer, bgpPeer+"Identifier"
	if t.primary == cbgpPeer+"State" {
		base, identifier = cbgpPeer, cbgpPeer+"RemoteIdentifier"
	}
	admin, local, remoteAS := base+"AdminStatus", base+"LocalAddr", base+"RemoteAs"
	established, lastError := base+"FsmEstablishedTime", base+"LastError"
	t.load(ctx, admin, local, remoteAS, identifier, established, lastError)

	keys := t.keys()
	rows := make([]routing.BGPPeer, 0, len(keys))
	for _, k := range keys {
		state := t.cell(t.primary, k, bgpState)
		if state.State == Absent || state.State == Unknown {
			continue
		}
		remote, err := bgpRemote(t.primary, k)
		if err != nil {
			t.invalid(t.primary, k)
			continue
		}
		row := routing.BGPPeer{
			Scope: c.scope, Source: t.primary, Index: k, RemoteAddress: remote,
			State:           state,
			AdminStatus:     t.cell(admin, k, bgpAdminStatus),
			RemoteAS:        t.number(remoteAS, k),
			Identifier:      t.cell(identifier, k, decodeRouterID),
			EstablishedTime: t.cell(established, k, bgpEstablishedTime),
			LastError:       t.cell(lastError, k, bgpLastError),
			LocalAddress: t.cell(local, k, func(v Value) (InetAddress, error) {
				return bgpLocal(remote.AddressType, v)
			}),
		}
		if base == bgpPeer && row.RemoteAS.Value > math.MaxUint16 {
			t.invalid(remoteAS, k)
			row.RemoteAS = Field[uint32]{State: Invalid}
		}
		rows = append(rows, row)
	}
	return t.finish(rows)
}

func bgpRemote(source Symbol, k Index) (InetAddress, error) {
	if source == cbgpPeer+"State" {
		// cbgpPeer2Type and cbgpPeer2RemoteAddr are not accessible.
		return ParseInetAddress(k)
	}
	addr, ok := addressIndex(k, true)
	if !ok {
		return InetAddress{}, ErrMalformed
	}
	return addr, nil
}

func bgpLocal(kind uint8, v Value) (InetAddress, error) {
	// cbgpPeer2Type describes the connection's address family. A zone
	// belongs to the individual address, so never copy the peer's zone.
	if v.Kind != Octets && v.Kind != Address {
		return InetAddress{}, ErrMalformed
	}
	addr := v.Bytes
	var zone uint32
	if kind == 3 || kind == 4 {
		if len(addr) < 4 {
			return InetAddress{}, ErrMalformed
		}
		zone = binary.BigEndian.Uint32(addr[len(addr)-4:])
		addr = addr[:len(addr)-4]
	}
	ip, ok := netip.AddrFromSlice(addr)
	if !ok || ip.Is4() != (kind == 1 || kind == 3) {
		return InetAddress{}, ErrMalformed
	}
	return InetAddress{AddressType: kind, Address: ip, Zone: zone}, nil
}

func bgpState(v Value) (routing.BGPState, error) {
	n, err := unsigned32(v)
	if err != nil || n < uint32(routing.BGPIdle) || n > uint32(routing.BGPEstablished) {
		return 0, ErrMalformed
	}
	return routing.BGPState(n), nil
}

func bgpAdminStatus(v Value) (routing.BGPAdminStatus, error) {
	n, err := unsigned32(v)
	if err != nil || n != uint32(routing.BGPStop) && n != uint32(routing.BGPStart) {
		return 0, ErrMalformed
	}
	return routing.BGPAdminStatus(n), nil
}

func decodeRouterID(v Value) (netip.Addr, error) {
	id, err := IP(v)
	if err != nil || !id.Is4() {
		return netip.Addr{}, ErrMalformed
	}
	return id, nil
}

func bgpEstablishedTime(v Value) (time.Duration, error) {
	n, err := unsigned32(v)
	return time.Duration(n) * time.Second, err
}

func bgpLastError(v Value) (routing.BGPNotification, error) {
	if v.Kind != Octets || len(v.Bytes) != 2 {
		return routing.BGPNotification{}, ErrMalformed
	}
	return routing.BGPNotification{Code: v.Bytes[0], Subcode: v.Bytes[1]}, nil
}
