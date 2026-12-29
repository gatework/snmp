package driver

import (
	"context"
	"encoding/binary"
	"strings"

	"github.com/gatework/snmp/internal/switching"
)

const (
	ciscoMembers     Symbol = "CISCO-LAG-MIB::clagAggPortListInterfaceIndexList"
	pagpGroup        Symbol = "CISCO-PAGP-MIB::pagpGroupIfIndex"
	pagpMode         Symbol = "CISCO-PAGP-MIB::pagpEthcOperationMode"
	extremeLoadshare Symbol = "EXTREME-PORT-MIB::extremePortLoadshare2Status"
	foundryPort      Symbol = "FOUNDRY-SN-SWITCH-GROUP-MIB::snSwPortIfIndex"
	foundryTrunk     Symbol = "FOUNDRY-SN-SWITCH-GROUP-MIB::snMSTrunkPortList"
	rapidIndex       Symbol = "RAPID-CITY::rcMltIfIndex"
	rapidDP          Symbol = "RAPID-CITY::rcMltDesignatedPort"
	rapidPorts       Symbol = "RAPID-CITY::rcMltPortMembers"
	huaweiTrunk      Symbol = "HUAWEI-IF-EXT-MIB::hwTrunkIfIndex"
	huaweiMember     Symbol = "HUAWEI-IF-EXT-MIB::hwTrunkValidEntry"
)

func (r *lagReader) add(src Symbol, group, member IfIndex) {
	if !portNumber(uint32(group)) || !portNumber(uint32(member)) || !r.links.Add(src, group, member) {
		r.invalid(src, numberKey(uint32(member)))
	}
}

func (r *lagReader) members(ctx context.Context) []LinkGroup {
	attached := r.col(ctx, dot3adAggPortAttachedAggID)
	fallback := len(attached) == 0 && (r.columns[dot3adAggPortAttachedAggID].Completion == Complete || r.columns[dot3adAggPortAttachedAggID].Completion == Unsupported)
	switch r.policy.Members {
	case switching.CiscoMembers:
		r.ciscoPorts(ctx)
		r.fromIndex(ctx, selectedID)
		r.fromIndex(ctx, pagpGroup)
		r.stackPorts(ctx, true)
	case switching.ExtremeMembers:
		r.extremePorts(ctx)
	case switching.ArubaMembers:
		r.arubaPorts(ctx)
	case switching.JuniperMembers:
		lower := r.lower(ctx)
		for _, idx := range SortedIndices(attached) {
			port, err := ParseIfIndex(idx)
			group := r.number(dot3adAggPortAttachedAggID, idx)
			if err != nil {
				r.invalid(dot3adAggPortAttachedAggID, idx)
				continue
			}
			if group.Value != 0 {
				r.add(dot3adAggPortAttachedAggID, lower.physical(IfIndex(group.Value)), lower.physical(port))
			}
		}
		return r.links.Groups()
	case switching.RapidMembers:
		r.rapidMembers(ctx)
	case switching.FoundryMembers:
		r.foundryPorts(ctx)
	case switching.HuaweiMembers:
		r.huaweiPorts(ctx)
	case switching.BitmapMembers:
		r.fromBits(ctx)
	case switching.AttachedMembers:
		if fallback {
			r.fromBits(ctx)
		}
	case switching.StackMembers:
		r.stackPorts(ctx, false)
	default:
		if fallback {
			r.stackPorts(ctx, false)
		}
	}
	r.fromIndex(ctx, dot3adAggPortAttachedAggID)
	return r.links.Groups()
}

func (r *lagReader) fromIndex(ctx context.Context, sym Symbol) {
	for _, idx := range SortedIndices(r.col(ctx, sym)) {
		port, err := ParseIfIndex(idx)
		if err != nil {
			r.invalid(sym, idx)
			continue
		}
		master := IfIndex(r.number(sym, idx).Value)
		if master == 0 {
			continue
		}
		if master == port {
			if sym == dot3adAggPortAttachedAggID {
				r.invalid(sym, idx)
			}
			continue
		}
		r.add(sym, master, port)
	}
}

func (r *lagReader) ciscoPorts(ctx context.Context) {
	for _, idx := range SortedIndices(r.col(ctx, ciscoMembers)) {
		id, err := ParseIfIndex(idx)
		data := r.octets(ciscoMembers, idx).Value
		if err != nil || len(data)%4 != 0 || len(data) > 256 {
			r.invalid(ciscoMembers, idx)
			continue
		}
		for len(data) > 0 {
			port := IfIndex(binary.BigEndian.Uint32(data))
			data = data[4:]
			if port != id {
				r.add(ciscoMembers, id, port)
			}
		}
	}
}

func (r *lagReader) stackPorts(ctx context.Context, cisco bool) {
	stack := r.col(ctx, ifStackStatus)
	if len(stack) == 0 {
		return
	}
	r.col(ctx, ifType)
	for _, idx := range SortedIndices(stack) {
		a, err := indexParts(idx, 2)
		if err != nil || a[0] == a[1] {
			r.invalid(ifStackStatus, idx)
			continue
		}
		if a[0] == 0 || a[1] == 0 || r.number(ifStackStatus, idx).Value != 1 {
			continue
		}
		kind := r.number(ifType, numberKey(a[0]))
		if kind.State != Present {
			r.invalid(ifType, numberKey(a[0]))
			continue
		}
		if cisco && kind.Value == 53 {
			r.col(ctx, pagpMode)
			mode := r.number(pagpMode, numberKey(a[1])).Value
			if mode != 2 && mode != 3 {
				continue
			}
		} else if kind.Value != 161 && kind.Value != 54 {
			continue
		}
		r.add(ifStackStatus, IfIndex(a[0]), IfIndex(a[1]))
	}
}

// PortList bits are bridge ports. Never substitute a bit position for an
// interface identifier if a bridge mapping is missing or interrupted.
func (r *lagReader) fromBits(ctx context.Context) {
	for _, idx := range SortedIndices(r.col(ctx, lagBitmap)) {
		master, err := ParseIfIndex(idx)
		if err != nil {
			r.invalid(lagBitmap, idx)
			continue
		}
		r.col(ctx, dot1dBasePortIfIndex)
		for _, p := range cell(r.projection, lagBitmap, idx, PortList).Value {
			member := r.bridgeInterface(numberKey(uint32(p)))
			if member.State == Present && member.Value != master {
				r.add(lagBitmap, master, member.Value)
			}
		}
	}
}

func (r *lagReader) foundryPorts(ctx context.Context) {
	for _, k := range SortedIndices(r.col(ctx, foundryTrunk)) {
		r.col(ctx, foundryPort)
		data := r.octets(foundryTrunk, k).Value
		if len(data)%2 != 0 {
			r.invalid(foundryTrunk, k)
			continue
		}
		for len(data) > 0 {
			idx := numberKey(uint32(binary.BigEndian.Uint16(data)))
			data = data[2:]
			if idx != "0" && idx != k {
				r.add(foundryTrunk, r.port(foundryPort, k).Value, r.port(foundryPort, idx).Value)
			}
		}
	}
}

func (r *lagReader) rapidKeys(ctx context.Context) map[Index]IfIndex {
	m := make(map[Index]IfIndex)
	for idx := range r.col(ctx, rapidIndex) {
		r.col(ctx, rapidDP)
		r.col(ctx, rapidPorts)
		id := r.port(rapidIndex, idx)
		if id.State != Present {
			continue
		}
		p := r.number(rapidDP, idx).Value
		bits := r.octets(rapidPorts, idx).Value
		if p > 0 && uint64(p/8) < uint64(len(bits)) && bits[p/8]&(0x80>>(p%8)) != 0 {
			id.Value = IfIndex(p)
		}
		m[idx] = id.Value
	}
	return m
}

func (r *lagReader) rapidMembers(ctx context.Context) {
	keys := r.rapidKeys(ctx)
	for _, idx := range SortedIndices(keys) {
		for _, p := range cell(r.projection, rapidPorts, idx, PortList).Value {
			if p > 1 {
				r.add(rapidPorts, keys[idx], IfIndex(p-1))
			}
		}
	}
}

type lagStack map[IfIndex][]IfIndex

func (r *lagReader) lower(ctx context.Context) lagStack {
	lower := make(lagStack)
	for _, k := range SortedIndices(r.col(ctx, ifStackStatus)) {
		a, err := indexParts(k, 2)
		if err != nil {
			r.invalid(ifStackStatus, k)
			continue
		}
		if a[0] != 0 && a[1] != 0 && r.number(ifStackStatus, k).Value == 1 {
			lower[IfIndex(a[0])] = append(lower[IfIndex(a[0])], IfIndex(a[1]))
		}
	}
	return lower
}

func (s lagStack) physical(id IfIndex) IfIndex {
	var parent IfIndex
	for _, p := range s[id] {
		if len(s[p]) != 0 {
			continue
		}
		if parent != 0 {
			return id
		}
		parent = p
	}
	if parent == 0 {
		return id
	}
	return parent
}

func (r *lagReader) aggregators(ctx context.Context, actors map[Index]Field[Value]) map[IfIndex]IfIndex {
	keys := make(map[IfIndex]IfIndex)
	if r.policy.Members == switching.RapidMembers {
		for k, id := range r.rapidKeys(ctx) {
			keys[r.port(rapidIndex, k).Value] = id
		}
	} else if r.policy.Members == switching.JuniperMembers {
		lower := r.lower(ctx)
		for k := range actors {
			actor, err := ParseIfIndex(k)
			if err != nil {
				r.invalid(actorSystem, k)
				continue
			}
			for _, member := range lower[actor] {
				master := IfIndex(r.number(dot3adAggPortAttachedAggID, numberKey(uint32(member))).Value)
				if master != 0 {
					keys[actor] = lower.physical(master)
					break
				}
			}
		}
	}
	return keys
}

func (r *lagReader) huaweiPorts(ctx context.Context) {
	main := r.col(ctx, huaweiTrunk)
	sub := r.col(ctx, huaweiMember)
	if len(main) == 0 || len(sub) == 0 {
		if len(r.issues) == 0 {
			r.fromBits(ctx)
		}
		return
	}
	for _, idx := range SortedIndices(sub) {
		if r.number(huaweiMember, idx).Value != 1 {
			continue
		}
		p, err := indexParts(idx, 2)
		if err != nil {
			r.invalid(huaweiMember, idx)
			continue
		}
		r.add(huaweiMember, r.port(huaweiTrunk, numberKey(p[0])).Value, IfIndex(p[1]))
	}
}

func (r *lagReader) names(ctx context.Context) map[Index]string {
	values := make(map[Index]string)
	for _, symbol := range []Symbol{ifName, ifDescr} {
		for k := range r.col(ctx, symbol) {
			if values[k] == "" {
				values[k] = r.text(symbol, k).Value
			}
		}
	}
	return values
}

func (r *lagReader) arubaPorts(ctx context.Context) {
	members := r.col(ctx, lagBitmap)
	if len(members) == 0 {
		return
	}
	names := make(map[string]IfIndex)
	for id, name := range r.names(ctx) {
		number, err := ParseIfIndex(id)
		if _, seen := names[name]; seen || err != nil {
			names[name] = 0
			continue
		}
		names[name] = number
	}
	for _, k := range SortedIndices(members) {
		id, err := ParseIfIndex(k)
		if err != nil {
			r.invalid(lagBitmap, k)
			continue
		}
		for member := range strings.SplitSeq(r.text(lagBitmap, k).Value, ",") {
			if name := strings.TrimSpace(member); name != "" {
				r.add(lagBitmap, id, names[name])
			}
		}
	}
}

func (r *lagReader) extremePorts(ctx context.Context) {
	for _, k := range SortedIndices(r.col(ctx, extremeLoadshare)) {
		a, err := indexParts(k, 2)
		if err != nil {
			r.invalid(extremeLoadshare, k)
			continue
		}
		if r.number(extremeLoadshare, k).Value == 1 {
			r.add(extremeLoadshare, IfIndex(a[0]), IfIndex(a[1]))
		}
	}
}
