package change

import (
	"context"
	"math"
	"strings"

	"github.com/gatework/snmp/internal/model"
)

func (p *planner) vlan(ctx context.Context, handler string, q Request, index, vid int64) {
	switch handler {
	case "vtp":
		p.vtp(ctx, q, index, vid)
	case "extreme":
		p.extreme(ctx, q, index, vid)
	case "hp":
		p.hp(ctx, q, index, vid)
	case "hp4000":
		p.hp4000(ctx, q, vid)
	case "foundry":
		p.foundry(ctx, q, vid)
	case "rapid":
		p.rapid(ctx, q, index, vid)
	default:
		p.fail(model.ErrUnsupported)
	}
}

func (p *planner) bridgePort(ctx context.Context, index int64) int64 {
	key := p.reverse(p.table(ctx, dot1dBasePortIfIndex, false), index)
	n, err := positive(key, math.MaxInt32)
	if err != nil {
		p.fail(err)
	}
	p.doc.Resolution.Branch = bridgeBranch
	p.doc.Resolution.Bit = new(uint32(n - 1))
	return n
}

// Bitmap offsets differ between Q-BRIDGE (bridge port minus one),
// RapidCity (ifIndex), and VTP (VLAN ID within its 1024-bit window).
func (p *planner) member(v model.Value, bit int64) bool {
	if v.Kind != model.Octets || bit < 0 || bit/8 >= int64(len(v.Bytes)) {
		p.require(false, "missing or short port bitmap")
		return false
	}
	return v.Bytes[bit/8]&(0x80>>uint(bit%8)) != 0
}

func (p *planner) modify(v model.Value, bit int64, enabled bool) model.Value {
	if p.member(v, bit) == enabled || p.err != nil {
		return v
	}
	copyValue := v.Clone()
	copyValue.Bytes[bit/8] ^= 0x80 >> uint(bit%8)
	return copyValue
}

func (p *planner) checkEgress(ctx context.Context, vid string, port int64) model.Value {
	forbidden := p.get(ctx, dot1qVLANForbiddenEgressPorts, vid)
	p.require(!p.member(forbidden, port-1), "VLAN membership forbidden")
	members := p.get(ctx, dot1qVLANStaticEgressPorts, vid)
	p.member(members, port-1)
	return members
}

func (p *planner) expectMembership(key, vid string, before model.Value, port int64) {
	if p.err != nil {
		return
	}
	oid, err := resolve(p.binding(key), vid)
	if err != nil {
		p.fail(err)
		return
	}
	p.doc.Effects = append(p.doc.Effects, Effect{Key: key, Index: vid, OID: oid, Expected: p.modify(before, port-1, true)})
}

func (p *planner) untagged(ctx context.Context, vid string, port int64, egress model.Value) model.Value {
	native := p.get(ctx, dot1qVLANStaticUntaggedPorts, vid)
	p.require(!p.member(native, port-1) || p.member(egress, port-1), "untagged port absent from egress list")
	return native
}

func (p *planner) hp(ctx context.Context, q Request, index, vid int64) {
	port := p.bridgePort(ctx, index)
	key := decimal(port)
	target := p.checkEgress(ctx, q.vlanIndex(), port)
	current := p.numeric(ctx, dot1qPvid, key)
	mode := p.numeric(ctx, dot1qPortAcceptableFrameTypes, key)
	p.require(mode == 1 || mode == 2, "unknown frame admission policy")
	if q.Action == TagVLAN {
		p.require(mode == 2 || current != vid, "cannot tag current untagged VLAN")
		native := p.untagged(ctx, q.vlanIndex(), port, target)
		p.require(!p.member(native, port-1), "cannot tag an untagged member")
		p.set(ctx, dot1qVLANStaticEgressPorts, q.vlanIndex(), p.modify(target, port-1, true))
		return
	}
	p.require(mode == 1, "access VLAN requires admission of untagged frames")
	native := p.untagged(ctx, q.vlanIndex(), port, target)
	p.set(ctx, dot1qPvid, key, unsigned(vid))
	p.expectMembership(dot1qVLANStaticEgressPorts, q.vlanIndex(), target, port)
	p.expectMembership(dot1qVLANStaticUntaggedPorts, q.vlanIndex(), native, port)
	if current != vid {
		p.require(current > 0 && current <= 4094, "unknown native VLAN")
		old := decimal(current)
		members := p.get(ctx, dot1qVLANStaticEgressPorts, old)
		p.require(p.member(members, port-1), "old VLAN membership inconsistent")
		p.set(ctx, dot1qVLANStaticEgressPorts, old, p.modify(members, port-1, false))
	}
}

func (p *planner) hp4000(ctx context.Context, q Request, vid int64) {
	key := p.reverse(p.table(ctx, hpVLANDot1QID, false), vid) + "." + q.portIndex()
	const tag = hpVLANMemberTagged2
	if q.Action == TagVLAN {
		p.set(ctx, tag, key, integer(1))
		return
	}
	rows := p.table(ctx, tag, false)
	old := p.unique(rows, func(i string, n int64) bool { return strings.HasSuffix(i, "."+q.portIndex()) && n == 2 }, false)
	if old == key {
		return
	}
	if old != "" {
		p.set(ctx, tag, old, integer(1))
	}
	p.set(ctx, tag, key, integer(2))
	if old != "" {
		p.set(ctx, tag, old, integer(3))
	}
}

func (p *planner) vtp(ctx context.Context, q Request, index, vid int64) {
	p.require(p.numeric(ctx, ifIndex, q.portIndex()) == index, "ifIndex not found")
	states := p.table(ctx, vtpVLANState, false)
	p.unique(states, func(i string, n int64) bool {
		return n == 1 && strings.Count(i, ".") == 1 && strings.HasSuffix(i, "."+q.vlanIndex())
	}, true)
	switch q.Action {
	case PortPVID:
		p.set(ctx, vlanTrunkPortNativeVLAN, q.portIndex(), integer(vid))
	case PortVLAN:
		p.set(ctx, vmVLAN, q.portIndex(), integer(vid))
	case NativeVLAN:
		mode := p.get(ctx, vlanTrunkPortDynamicState, q.portIndex())
		switch {
		case equal(mode, integer(1)), equal(mode, integer(5)):
			p.set(ctx, vlanTrunkPortNativeVLAN, q.portIndex(), integer(vid))
		case mode.Kind == model.Missing, equal(mode, integer(2)), equal(mode, integer(3)), equal(mode, integer(4)):
			p.set(ctx, vmVLAN, q.portIndex(), integer(vid))
		default:
			p.fail(ErrConflict)
		}
	case TagVLAN, UntagVLAN:
		p.doc.Resolution.Bit = new(uint32(vid % 1024))
		key := trunkMembers[vid/1024]
		serial := p.numeric(ctx, vlanTrunkPortSetSerialNo, "")
		p.require(serial <= math.MaxInt32, "invalid VTP test-and-increment")
		current := p.get(ctx, key, q.portIndex())
		next := p.modify(current, vid%1024, q.Action == TagVLAN)
		if equal(current, next) {
			return
		}
		// Check TestAndIncr in the same PDU as the membership update.
		guard := p.transition(ctx, vlanTrunkPortSetSerialNo, "", integer(serial), integer((serial+1)&math.MaxInt32))
		p.add(guard, p.assign(ctx, key, q.portIndex(), next))
	default:
		p.fail(model.ErrUnsupported)
	}
}

func (p *planner) foundry(ctx context.Context, q Request, vid int64) {
	const status = snVLANByPortMemberRowStatus
	const mode = snVLANByPortMemberTagMode
	p.require(p.numeric(ctx, snVLANByPortCfgVLANID, q.vlanIndex()) == vid, "unknown Foundry VLAN")
	rows := p.table(ctx, mode, false)
	old := p.unique(rows, func(i string, n int64) bool { return n == 2 && strings.HasSuffix(i, "."+q.portIndex()) }, true)
	key := q.vlanIndex() + "." + q.portIndex()
	if key == old {
		return
	}
	if _, ok := rows[key]; ok {
		p.require(p.numeric(ctx, status, key) == 2, "invalid destination membership")
		p.add(p.transition(ctx, status, key, integer(3), missing()))
		// Removing the row implicitly removes its tag column.
		oid, err := resolve(p.binding(mode), key)
		if err != nil {
			p.fail(err)
			return
		}
		p.current[oid] = missing()
	}
	p.require(p.numeric(ctx, status, old) == 2, "invalid old membership")
	p.add(p.transition(ctx, status, old, integer(3), missing()))
	create := p.transition(ctx, status, key, integer(4), integer(2))
	tag := p.transition(ctx, mode, key, integer(2), integer(2))
	p.require(create.Before.Kind == model.Missing && tag.Before.Kind == model.Missing, "Foundry destination already exists")
	p.add(create, tag)
}
