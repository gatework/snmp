package driver

import (
	"context"
	"errors"
	"net/netip"
	"strings"
)

type confirmedAddresses map[netip.Addr]struct{}

func confirmed(addresses []netip.Addr) confirmedAddresses {
	set := make(confirmedAddresses, len(addresses))
	for _, addr := range addresses {
		ip := addr.Unmap()
		if ip.Is4() && !ip.IsLoopback() && !ip.IsUnspecified() {
			set[ip] = struct{}{}
		}
	}
	return set
}

type rootSelection struct {
	confirmed confirmedAddresses
	seen      map[netip.Addr]bool
}

func (s *rootSelection) choose(f Field[sourceValue]) netip.Addr {
	const maxCandidates = 10
	if f.State != Present || len(s.seen) >= maxCandidates {
		return netip.Addr{}
	}
	ip, err := netip.ParseAddr(f.Value.Text)
	if err != nil || !ip.Is4() || ip.IsUnspecified() || ip.IsLoopback() || s.seen[ip] {
		return netip.Addr{}
	}
	s.seen[ip] = true
	if _, ok := s.confirmed[ip]; ok {
		return ip
	}
	return netip.Addr{}
}

// RootAddress selects a management address in the current scope.
// Only the bound Reader is ever consulted, never a candidate endpoint.
func (c *Client) RootAddress(ctx context.Context, addresses ...netip.Addr) (Field[netip.Addr], error) {
	ctx = c.operation(ctx)
	if err := ctx.Err(); err != nil {
		return Field[netip.Addr]{}, err
	}
	if c.session != nil {
		if err := c.session.Use(ctx, func() error { return nil }); err != nil {
			return Field[netip.Addr]{}, err
		}
	}
	id := c.Provider(ctx, "routing")
	kind := rootSource(id)
	if kind == "" {
		return Field[netip.Addr]{}, ErrUnsupported
	}
	r := componentReader{client: c, class: id, cache: make(map[string]Sample[sourceData])}

	selected := r.selectRoot(ctx, kind, confirmed(addresses))
	if r.issue != nil {
		return Field[netip.Addr]{State: Unknown}, errors.Join(ErrIncomplete, r.issue)
	}
	if !r.available {
		return Field[netip.Addr]{}, ErrUnsupported
	}
	if !selected.IsValid() {
		return Field[netip.Addr]{State: Absent}, nil
	}
	return Field[netip.Addr]{State: Present, Value: selected}, nil
}

func (r *componentReader) selectRoot(ctx context.Context, kind string, set confirmedAddresses) netip.Addr {
	switch kind {
	case "layer2.allied":
		// Allied.pm spells its atNetAddress mapping "ip_adresses". The method
		// assumes a single address. Numeric order makes multiple rows stable.
		values := r.col(ctx, "ip_adresses")
		for _, idx := range SortedIndices(values) {
			return r.directRoot(values[idx])
		}
		return netip.Addr{}
	case "layer1.cyclades":
		f := r.scalar(ctx, "cy5k_root_ip")
		if f.State != Present && r.issue == nil {
			f = r.scalar(ctx, "cy_root_ip")
		}
		return r.directRoot(f)
	}

	if len(set) == 0 {
		r.available = true
		return netip.Addr{}
	}
	s := rootSelection{confirmed: set, seen: make(map[netip.Addr]bool)}
	switch kind {
	case "layer3":
		return r.ospfRoot(ctx, &s)
	case "layer3.bayrs":
		return r.bayRoot(ctx, &s)
	case "layer3.passport":
		return r.passportRoot(ctx, &s)
	}
	return netip.Addr{}
}

func (r *componentReader) directRoot(f Field[sourceValue]) netip.Addr {
	if f.State != Present {
		return netip.Addr{}
	}
	addr, e := netip.ParseAddr(f.Value.Text)
	if e != nil && len(f.Value.Raw.Bytes) == 4 {
		addr = netip.AddrFrom4([4]byte(f.Value.Raw.Bytes))
	}
	if !addr.Is4() {
		r.issue = ErrMalformed
		return netip.Addr{}
	}
	return addr
}

func (r *componentReader) ospfRoot(ctx context.Context, s *rootSelection) netip.Addr {
	router := r.scalar(ctx, "router_ip")
	hosts := r.col(ctx, "ospf_ip")
	if root := s.match(router, hosts); root.IsValid() {
		return root
	}
	for _, idx := range componentOrder(hosts) {
		if ip := s.choose(hosts[idx]); ip.IsValid() {
			return ip
		}
	}
	return netip.Addr{}
}

func (s *rootSelection) match(router Field[sourceValue], addresses componentFields) netip.Addr {
	for _, f := range addresses {
		if f.State == Present && f.Value.Text == router.Value.Text {
			return s.choose(router)
		}
	}
	return netip.Addr{}
}

func (r *componentReader) bayRoot(ctx context.Context, s *rootSelection) netip.Addr {
	index := r.col(ctx, "old_ip_index")
	table := r.col(ctx, "old_ip_table")
	for _, idx := range SortedIndices(index) {
		if index[idx].Value.Text == "0" {
			if ip := s.choose(table[idx]); ip.IsValid() {
				return ip
			}
		}
	}
	if r.issue == nil {
		return s.choose(r.scalar(ctx, "ospf_rtr_id"))
	}
	return netip.Addr{}
}

func (r *componentReader) passportRoot(ctx context.Context, s *rootSelection) netip.Addr {
	model := r.passportModel(ctx).Value.Text
	addresses := r.col(ctx, "rc_ip_addr")
	if passportCPU.MatchString(model) || strings.Contains(model, "16") || strings.Contains(model, "VSP") {
		types := r.col(ctx, "rc_ip_type")
		for _, idx := range componentOrder(types) {
			if strings.Contains(strings.ToLower(types[idx].Value.Text), "circuitless") {
				if ip := s.choose(addresses[idx]); ip.IsValid() {
					return ip
				}
			}
		}
		if ip := s.choose(r.scalar(ctx, "rc_virt_ip")); ip.IsValid() {
			return ip
		}
	}
	if root := s.match(r.scalar(ctx, "router_ip"), addresses); root.IsValid() {
		return root
	}
	ports := r.col(ctx, "sonmp_topo_port")
	for _, idx := range componentOrder(ports) {
		if ports[idx].Value.Text == "0" {
			if ip := s.choose(r.col(ctx, "sonmp_topo_ip")[idx]); ip.IsValid() {
				return ip
			}
		}
	}
	return netip.Addr{}
}

func rootSource(id string) string {
	switch id {
	case "layer1.cyclades":
		return "layer1.cyclades"
	case "layer2.allied":
		return "layer2.allied"
	case "layer2.baystack", "layer2.hp", "layer2.hp4000", "layer3", "layer3.aironet", "layer3.alcatellucent", "layer3.alteonad", "layer3.altiga", "layer3.arista", "layer3.aruba", "layer3.arubacx", "layer3.arubainstant", "layer3.bluecoatsg", "layer3.c1300", "layer3.c3550", "layer3.c4000", "layer3.c6500", "layer3.cambium", "layer3.checkpoint", "layer3.ciena", "layer3.cisco", "layer3.ciscoasa", "layer3.ciscofwsm", "layer3.ciscoswitch", "layer3.contivity", "layer3.cumulus", "layer3.dell", "layer3.dlink", "layer3.edgeswitch", "layer3.enterasys", "layer3.erx", "layer3.extreme", "layer3.extremewing", "layer3.f5", "layer3.f5os", "layer3.force10", "layer3.fortinet", "layer3.foundry", "layer3.genua", "layer3.h3c", "layer3.hp9300", "layer3.huawei", "layer3.ibmgbtor", "layer3.juniper", "layer3.lancom", "layer3.lantronix", "layer3.lenovo", "layer3.maipu", "layer3.meraki", "layer3.microsoft", "layer3.mikrotik", "layer3.n1600", "layer3.netonix", "layer3.netscreen", "layer3.netsnmp", "layer3.nexus", "layer3.oneaccess", "layer3.onyx", "layer3.packetfront", "layer3.paloalto", "layer3.pf", "layer3.pica8", "layer3.redlion", "layer3.ruckuscontroller", "layer3.scalance", "layer3.siemens", "layer3.silverpeak", "layer3.sonic", "layer3.sonicwall", "layer3.sophos", "layer3.steelfusion", "layer3.steelhead", "layer3.steelheadex", "layer3.sun", "layer3.tachyon", "layer3.tasman", "layer3.teltonika", "layer3.teltonikarutos", "layer3.timetra", "layer3.vmware", "layer3.voss", "layer3.vyos", "layer3.whiterabbit":
		return "layer3"
	case "layer3.bayrs":
		return "layer3.bayrs"
	case "layer3.passport":
		return "layer3.passport"
	}
	return ""
}
