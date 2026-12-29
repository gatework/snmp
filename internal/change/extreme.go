package change

import (
	"context"
	"slices"
	"strings"

	"github.com/gatework/snmp/internal/model"
)

func (p *planner) extreme(ctx context.Context, q Request, index, vid int64) {
	tags := p.table(ctx, extremeVLANEncapsIfTag, true)
	if p.err != nil {
		return
	}
	if len(tags) != 0 {
		p.doc.Resolution.Branch = "encapsulation"
		p.encapsulation(ctx, q, tags, vid)
		return
	}
	port := p.bridgePort(ctx, index)
	egress := p.checkEgress(ctx, q.vlanIndex(), port)
	native := p.get(ctx, dot1qVLANStaticUntaggedPorts, q.vlanIndex())
	isNative := p.member(native, port-1)
	member := p.member(egress, port-1)
	p.require(!isNative || member, "untagged port absent from egress list")
	switch q.Action {
	case TagVLAN, UntagVLAN:
		p.require(!isNative, "cannot change tagged membership of native VLAN")
		p.set(ctx, dot1qVLANStaticEgressPorts, q.vlanIndex(), p.modify(egress, port-1, q.Action == TagVLAN))
	case PortVLAN, PortPVID:
		if member && !isNative {
			p.require(q.Action == PortVLAN, "tagged VLAN cannot be PVID")
			p.set(ctx, dot1qVLANStaticEgressPorts, q.vlanIndex(), p.modify(egress, port-1, false))
		}
		p.require(p.numeric(ctx, dot1qPvid, decimal(port)) != vid || isNative, "current PVID has conflicting membership")
		p.set(ctx, dot1qPvid, decimal(port), unsigned(vid))
		// A PVID move re-adds the port untagged. A preceding temporary
		// removal must therefore differ from the final egress readback.
		p.expectMembership(dot1qVLANStaticEgressPorts, q.vlanIndex(), egress, port)
		p.expectMembership(dot1qVLANStaticUntaggedPorts, q.vlanIndex(), native, port)
	default:
		p.fail(model.ErrUnsupported)
	}
}

func (p *planner) encapsulation(ctx context.Context, q Request, tags map[string]int64, vid int64) {
	encap := p.reverse(tags, vid)
	const status = ifStackStatus
	if q.Action == TagVLAN || q.Action == UntagVLAN {
		p.stackRow(ctx, encap+"."+q.portIndex(), q.Action == TagVLAN)
		return
	}
	stack := p.table(ctx, status, false)
	// Only remove interfaces positively identified as VLANs. ifStack also
	// contains unrelated relationships, including aggregate membership.
	parents := make(map[string]bool)
	var target string
	var old []string
	for row, state := range stack {
		high, low, ok := strings.Cut(row, ".")
		p.require(ok && !strings.Contains(low, "."), "malformed stack index")
		if state != 1 || high == "0" || low == "0" {
			continue
		}
		if _, ok := tags[low]; ok {
			parents[high] = true
		}
		if low == encap {
			p.require(target == "", "ambiguous VLAN interface")
			target = high
		}
		if low == q.portIndex() {
			old = append(old, high)
		}
	}
	p.require(target != "", "no VLAN above encapsulation interface")
	slices.Sort(old)
	for _, high := range old {
		if high == target {
			continue
		}
		_, tagged := tags[high]
		if tagged && q.Action == PortPVID {
			continue
		}
		p.require(tagged || parents[high], "unidentified stack relation")
		p.stackRow(ctx, high+"."+q.portIndex(), false)
	}
	key := target + "." + q.portIndex()
	if _, exists := stack[key]; !exists {
		p.stackRow(ctx, key, true)
	} else {
		p.require(stack[key] == 1, "inactive VLAN interface")
	}
}

func (p *planner) stackRow(ctx context.Context, index string, create bool) {
	const status = ifStackStatus
	if create {
		a := p.transition(ctx, status, index, integer(4), integer(1))
		p.require(a.Before.Kind == model.Missing, "stack link already exists")
		p.add(a)
		return
	}
	a := p.transition(ctx, status, index, integer(6), missing())
	p.require(equal(a.Before, integer(1)), "no active stack link")
	p.add(a)
}
