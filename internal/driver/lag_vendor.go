package driver

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"

	"github.com/gatework/snmp/internal/query"
	"github.com/gatework/snmp/internal/switching"
)

const (
	vpcMIB               = "CISCO-VPC-MIB::cVpc"
	vpcRole       Symbol = vpcMIB + "RoleStatus"
	vpcSystem     Symbol = vpcMIB + "SystemOperMacAddress"
	vpcPeer       Symbol = vpcMIB + "PeerKeepAliveDestAddr"
	vpcStatus     Symbol = vpcMIB + "PeerKeepAliveStatus"
	vpcPeerLink   Symbol = vpcMIB + "StatusPeerLinkIfIndex"
	vpcHostLink   Symbol = vpcMIB + "StatusHostLinkIfIndex"
	vpcHostStatus Symbol = vpcMIB + "StatusHostLinkStatus"

	vsxMIB           = "ARUBAWIRED-VSX-MIB::arubaWiredVsx"
	vsxRole   Symbol = vsxMIB + "DeviceRole"
	vsxPort   Symbol = vsxMIB + "IslPort"
	vsxStatus Symbol = vsxMIB + "IslOperState"
	vsxPeer   Symbol = vsxMIB + "KeepAlivePeerIPAddr"
	vsxMAC    Symbol = vsxMIB + "DeviceOperSystemID"
	vsxType   Symbol = vsxMIB + "AggregatorType"

	rcSystem      Symbol = "RAPID-CITY::rcLacpGlobalSmltSysId"
	rcType        Symbol = "RAPID-CITY::rcMltMltType"
	rcRunningType Symbol = "RAPID-CITY::rcMltRunningType"

	mlagMIB              = "EXTREME-MLAG-MIB::extremeMlag"
	mlagPeer      Symbol = mlagMIB + "PeerIP"
	mlagStatus    Symbol = mlagMIB + "PeerCheckPointStatus"
	mlagMAC       Symbol = mlagMIB + "PeerOperLacpMac"
	mlagID        Symbol = mlagMIB + "PortId"
	mlagPortPeer  Symbol = mlagMIB + "PortPeer"
	mlagPortState Symbol = mlagMIB + "PortLocalLinkStatus"
)

func (r *lagReader) enrich(ctx context.Context, data switching.Aggregation) {
	switch r.policy.Domains {
	case switching.VPC:
		r.vpc(ctx, data)
	case switching.VSX:
		r.vsx(ctx, data)
	case switching.RapidIST:
		r.rapidDomains(ctx, data)
	case switching.ExtremeMLAG:
		r.extreme(ctx, data)
	}
}

func (r *lagReader) vpc(ctx context.Context, data switching.Aggregation) {
	for _, sym := range []Symbol{vpcRole, vpcSystem, vpcPeer, vpcStatus, vpcPeerLink, vpcHostLink, vpcHostStatus} {
		r.col(ctx, sym)
	}
	for key := range r.columns[vpcRole].Data {
		link := cell(r.projection, vpcPeerLink, key, lagIfIndex)
		if link.State == Present && link.Value == 0 {
			link.State = Absent
		}
		data.Domains[string(key)] = switching.MLAGDomain{
			Kind: "vpc", Role: r.number(vpcRole, key), PeerLink: link,
			Peer: cell(r.projection, vpcPeer, key, IP), Status: r.number(vpcStatus, key),
			SystemMAC: cell(r.projection, vpcSystem, key, lagMAC),
		}
	}
	for key := range r.columns[vpcPeerLink].Data {
		if id := cell(r.projection, vpcPeerLink, key, lagIfIndex); id.State == Present && id.Value != 0 {
			lagGroup(data.Groups, id.Value).PeerLink = true
		}
	}
	for _, key := range SortedIndices(r.columns[vpcHostLink].Data) {
		domain, number, ok := strings.Cut(string(key), ".")
		id := cell(r.projection, vpcHostLink, key, lagIfIndex)
		if !ok || id.State != Present || id.Value == 0 {
			continue
		}
		lagGroup(data.Groups, id.Value).MC = &switching.MultiChassis{
			Kind: "vpc", Domain: domain, Group: number, State: r.number(vpcHostStatus, key),
		}
	}
}

func lagIfIndex(v Value) (IfIndex, error) {
	n, e := nonnegativeInt32(v)
	return IfIndex(n), e
}

func lagScalar[T any](ctx context.Context, r *lagReader, sym Symbol, decode query.Decoder[T]) Field[T] {
	v, err := query.Get(ctx, r.reader, r.directory(), query.Scalar[T]{Symbol: sym, Decode: decode})
	if err != nil {
		r.issues = append(r.issues, fmt.Errorf("%s: %w", sym, err))
	}
	if v.State == Present {
		r.available = true
	}
	return v
}

// Some MLAG agents encode InetAddress and MacAddress as display strings.
func peerAddr(v Value) (netip.Addr, error) {
	if v.Kind == Octets {
		if ip, e := netip.ParseAddr(strings.TrimSpace(string(v.Bytes))); e == nil && ip.Zone() == "" {
			return ip, nil
		}
	}
	return IP(v)
}

func peerMAC(v Value) ([6]byte, error) {
	if v.Kind == Octets && len(v.Bytes) != 6 {
		if mac, e := net.ParseMAC(strings.TrimSpace(string(v.Bytes))); e == nil && len(mac) == 6 {
			return [6]byte(mac), nil
		}
	}
	return lagMAC(v)
}

func (r *lagReader) vsx(ctx context.Context, data switching.Aggregation) {
	role := lagScalar(ctx, r, vsxRole, unsigned32)
	port := lagScalar(ctx, r, vsxPort, interfaceText)
	name := strings.TrimSpace(port.Value)
	names := r.names(ctx)
	link := Field[IfIndex]{State: port.State}
	if port.State == Present {
		link.State = Absent
	}
	if name != "" && name != "0" {
		for idx, label := range names {
			if label != name {
				continue
			}
			id, e := ParseIfIndex(idx)
			if e != nil || link.State == Present {
				link = Field[IfIndex]{State: Invalid}
				r.invalid(vsxPort, idx)
				break
			}
			link = Field[IfIndex]{State: Present, Value: id}
		}
	}
	if role.Value != 1 && role.Value != 2 && link.State != Present {
		return
	}
	data.Domains["vsx"] = switching.MLAGDomain{
		Kind: "vsx", Role: role, PeerLink: link,
		Peer: lagScalar(ctx, r, vsxPeer, peerAddr), Status: lagScalar(ctx, r, vsxStatus, unsigned32),
		SystemMAC: lagScalar(ctx, r, vsxMAC, peerMAC),
	}
	if link.State == Present {
		lagGroup(data.Groups, link.Value).PeerLink = true
	}
	for k := range r.col(ctx, vsxType) {
		id, err := ParseIfIndex(k)
		if err != nil {
			r.invalid(vsxType, k)
			continue
		}
		if id == link.Value || r.number(vsxType, k).Value != 2 {
			continue
		}
		label := names[k]
		if label == "" {
			label = string(k)
		}
		if suffix, ok := strings.CutPrefix(label, "lag"); ok {
			if num, e := strconv.ParseUint(suffix, 10, 64); e == nil {
				label = strconv.FormatUint(num, 10)
			}
		}
		lagGroup(data.Groups, id).MC = &switching.MultiChassis{Kind: "vsx", Group: label, Domain: "vsx"}
	}
}

func (r *lagReader) rapidDomains(ctx context.Context, data switching.Aggregation) {
	type ist struct {
		kind               string
		peer, status, vlan Symbol
	}
	tables := []ist{{"vist", "RAPID-CITY::rcVirtualIstPeerIp", "RAPID-CITY::rcVirtualIstSessionStatus", "RAPID-CITY::rcVirtualIstVlanId"}}
	if r.policy.IST {
		tables = append(tables, ist{"ist", "RAPID-CITY::rcMltIstPeerIp", "RAPID-CITY::rcMltIstSessionStatus", "RAPID-CITY::rcMltIstVlanId"})
	}
	var domain string
	var mac Field[[6]byte]
	for _, table := range tables {
		peer := lagScalar(ctx, r, table.peer, peerAddr)
		if peer.State != Present || peer.Value.IsUnspecified() {
			continue
		}
		if domain == "" {
			domain = table.kind
			mac = lagScalar(ctx, r, rcSystem, lagMAC)
		}
		vlan := lagScalar(ctx, r, table.vlan, unsigned32)
		data.Domains[table.kind] = switching.MLAGDomain{
			Kind: table.kind, Peer: peer, SystemMAC: mac, Status: lagScalar(ctx, r, table.status, unsigned32),
			VLAN: Field[VLANIndex]{State: vlan.State, Value: VLANIndex(vlan.Value)},
		}
	}
	r.col(ctx, rcType)
	r.col(ctx, rcRunningType)
	for k, id := range r.rapidKeys(ctx) {
		switch r.number(rcType, k).Value {
		case 3:
			if domain != "" {
				lagGroup(data.Groups, id).MC = &switching.MultiChassis{Kind: "smlt", Group: string(k), Domain: domain, State: r.number(rcRunningType, k)}
			}
		case 2, 4:
			lagGroup(data.Groups, id).PeerLink = true
		}
	}
}

func (r *lagReader) extreme(ctx context.Context, data switching.Aggregation) {
	for _, sym := range []Symbol{mlagPeer, mlagStatus, mlagMAC, mlagPortPeer, mlagPortState, mlagID} {
		r.col(ctx, sym)
	}
	for idx := range r.columns[mlagPeer].Data {
		parts, e := r.directory().DecodeIndex(mlagPeer, idx)
		if e != nil || len(parts) != 1 || parts[0].Value.Kind != Octets {
			r.invalid(mlagPeer, idx)
			continue
		}
		name := string(parts[0].Value.Bytes)
		data.Domains[name] = switching.MLAGDomain{
			Kind: "mlag", Peer: cell(r.projection, mlagPeer, idx, peerAddr),
			Status: r.number(mlagStatus, idx), SystemMAC: cell(r.projection, mlagMAC, idx, lagMAC),
		}
	}
	byPort := make(map[IfIndex]*switching.LAG)
	for _, g := range data.Groups {
		for port := range g.Members {
			byPort[port] = g
		}
	}
	for _, k := range SortedIndices(r.columns[mlagID].Data) {
		port, err := ParseIfIndex(k)
		if err != nil {
			r.invalid(mlagID, k)
			continue
		}
		g := data.Groups[port]
		if g == nil {
			g = byPort[port]
		}
		if g == nil {
			g = lagGroup(data.Groups, port)
			g.Source = mlagID
			g.Members[port] = r.identity(ctx, memberSystem, memberKey, k)
		}
		number := r.number(mlagID, k)
		if number.State != Present {
			continue
		}
		g.MC = &switching.MultiChassis{
			Kind: "mlag", Group: string(numberKey(number.Value)), Domain: r.text(mlagPortPeer, k).Value, State: r.number(mlagPortState, k),
		}
	}
}
