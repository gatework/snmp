package change

import (
	"context"

	"github.com/gatework/snmp/internal/model"
)

func (p *planner) lifecycle(ctx context.Context, q Request, vid int64) {
	if vid > 4094 {
		p.fail(ErrInvalid)
		return
	}
	const key = rcVLANRowStatus
	if q.Action == CreateVLAN {
		if q.Text == "" || !validText(q.Text, 64) {
			p.fail(ErrInvalid)
			return
		}
		value := octets([]byte(q.Text))
		name := p.transition(ctx, rcVLANName, q.vlanIndex(), value, value)
		status := p.transition(ctx, key, q.vlanIndex(), integer(4), integer(1))
		p.require(name.Before.Kind == model.Missing && status.Before.Kind == model.Missing, "VLAN already exists")
		p.add(name, status)
		return
	}
	if q.Text != "" {
		p.fail(ErrInvalid)
		return
	}
	p.require(p.numeric(ctx, rcVLANID, q.vlanIndex()) == vid, "unknown VLAN")
	status := p.transition(ctx, key, q.vlanIndex(), integer(6), missing())
	p.require(equal(status.Before, integer(1)), "VLAN is not active")
	p.add(status)
}

func (p *planner) rapid(ctx context.Context, q Request, index, vid int64) {
	p.require(p.numeric(ctx, ifIndex, q.portIndex()) == index, "ifIndex not found")
	p.require(p.numeric(ctx, rcVLANID, q.vlanIndex()) == vid, "unknown VLAN")
	p.doc.Resolution.Bit = new(uint32(index))
	const key = rcVLANPortMembers
	const pvid = rcVLANPortDefaultVLANID
	members := p.get(ctx, key, q.vlanIndex())
	member := p.member(members, index)
	switch q.Action {
	case PortPVID:
		p.require(member, "PVID must be a member")
		p.set(ctx, pvid, q.portIndex(), integer(vid))
	case UntagVLAN:
		p.require(p.numeric(ctx, pvid, q.portIndex()) != vid, "cannot remove the PVID")
		p.set(ctx, key, q.vlanIndex(), p.modify(members, index, false))
	case TagVLAN, PortVLAN:
		forbidden := p.get(ctx, rcVLANNotAllowToJoin, q.vlanIndex())
		p.require(!p.member(forbidden, index), "VLAN membership forbidden")
		p.set(ctx, key, q.vlanIndex(), p.modify(members, index, true))
		if q.Action == TagVLAN {
			return
		}
		p.require(p.sendsUntagged(ctx, q.portIndex()), "port sends its PVID tagged")
		old := p.numeric(ctx, pvid, q.portIndex())
		p.require(old > 0 && old <= 4094, "missing or invalid PVID")
		if old == vid {
			// Membership must have been observed before any proposed change.
			p.require(member, "current PVID lacks membership")
			return
		}
		previous := p.get(ctx, key, decimal(old))
		p.require(p.member(previous, index), "PVID not in old membership")
		p.set(ctx, key, decimal(old), p.modify(previous, index, false))
		p.set(ctx, pvid, q.portIndex(), integer(vid))
	default:
		p.fail(model.ErrUnsupported)
	}
}

func (p *planner) sendsUntagged(ctx context.Context, index string) bool {
	mode := p.get(ctx, rcVLANPortPerformTagging, index)
	switch {
	case mode.Kind == model.Missing:
		return p.numeric(ctx, rcVLANPortType, index) == 1
	case equal(mode, integer(1)):
		return p.numeric(ctx, rcVLANPortUntagDefaultVLAN, index) == 1
	case equal(mode, integer(2)), equal(mode, integer(4)):
		return true
	default:
		return false
	}
}
