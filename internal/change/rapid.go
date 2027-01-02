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
	if q.Action == TagVLAN || q.Action == UntagVLAN {
		p.requireRapidTagged(ctx, q)
	}
	switch q.Action {
	case PortPVID:
		p.require(member, "PVID must be a member")
		p.set(ctx, pvid, q.portIndex(), integer(vid))
	case UntagVLAN:
		p.set(ctx, key, q.vlanIndex(), p.modify(members, index, false))
	case TagVLAN, PortVLAN:
		forbidden := p.get(ctx, rcVLANNotAllowToJoin, q.vlanIndex())
		p.require(!p.member(forbidden, index), "VLAN membership forbidden")
		p.set(ctx, key, q.vlanIndex(), p.modify(members, index, true))
		if q.Action == TagVLAN {
			return
		}
		mode := p.rapidTagging(ctx, q.portIndex())
		target := model.VLANIndex(q.VLAN)
		native := mode.Untagged(target, model.Field[model.VLANIndex]{State: model.Present, Value: target})
		p.require(native.State == model.Present && native.Value, "port must send its PVID untagged")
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

// Only observed settings can justify a write. In particular, a missing
// UntagDefault flag must not be replaced with the MIB's factory default.
func (p *planner) rapidTagging(ctx context.Context, index string) model.RapidTagging {
	readSetting := func(key string) model.Field[uint32] {
		v := p.get(ctx, key, index)
		if v.Kind == model.Missing {
			return model.Field[uint32]{State: model.Absent}
		}
		if v.Kind != model.Integer || !p.binding(key).permits(v.Int) {
			p.require(false, "invalid port tagging setting")
			return model.Field[uint32]{State: model.Invalid}
		}
		return model.Field[uint32]{State: model.Present, Value: uint32(v.Int)}
	}
	mode := model.RapidTagging{PerformTagging: readSetting(rcVLANPortPerformTagging)}
	if mode.PerformTagging.State == model.Absent {
		mode.PortType = readSetting(rcVLANPortType)
	} else if mode.PerformTagging.Value == 1 {
		mode.UntagDefault = readSetting(rcVLANPortUntagDefaultVLAN)
	}
	return mode
}

func (p *planner) requireRapidTagged(ctx context.Context, q Request) {
	mode := p.rapidTagging(ctx, q.portIndex())
	vlan := model.VLANIndex(q.VLAN)
	var pvid model.Field[model.VLANIndex]
	native := mode.Untagged(vlan, pvid)
	// Selective tagging depends on the current PVID. Removal must also
	// protect the PVID on ports where every VLAN is tagged.
	if native.State == model.Unknown || q.Action == UntagVLAN {
		current := p.numeric(ctx, rcVLANPortDefaultVLANID, q.portIndex())
		p.require(current <= 4094, "invalid PVID")
		p.require(q.Action != UntagVLAN || current != int64(q.VLAN), "cannot remove the PVID")
		if current > 0 {
			pvid = model.Field[model.VLANIndex]{State: model.Present, Value: model.VLANIndex(current)}
		}
		native = mode.Untagged(vlan, pvid)
	}
	p.require(native.State == model.Present && !native.Value, "port must send this VLAN tagged")
}
