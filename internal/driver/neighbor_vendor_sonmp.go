package driver

import (
	"context"
	"fmt"
	"net/netip"
	"strings"

	"github.com/gatework/snmp/internal/neighbors"
)

func sonmpNeighbors(ctx context.Context, r Reader, layout neighbors.Numbering) (Sample[[]Neighbor], error) {
	t := project(ctx, r, s5EnMsTopNmmChassisType, s5EnMsTopNmmEnhancedChassisType)
	mac, arity := s5EnMsTopNmmMACAddr, 4
	if t.primary == s5EnMsTopNmmEnhancedChassisType {
		mac, arity = s5EnMsTopNmmEnhancedMACAddr, 5
	}
	t.load(ctx, mac, ifName, ifDescr)
	names := t.reverseInterfaces(ifName)
	descriptions := t.reverseInterfaces(ifDescr)
	platforms := t.enumLabels(t.primary)
	var rows []Neighbor
	for _, key := range t.keys() {
		parts := t.neighborIndex(t.primary, key, arity)
		if parts == nil || parts[1].Value.Int == 0 {
			continue
		}
		ip, ok := netip.AddrFromSlice(parts[arity-2].Value.Bytes)
		if !ok {
			t.invalid(t.primary, key)
			continue
		}
		row := Neighbor{Key: key, Protocol: SONMP, Source: t.primary, Platform: t.enumLabel(t.primary, key, platforms)}
		if !ip.IsUnspecified() {
			row.ManagementAddresses = []netip.Addr{ip}
		}
		t.neighborMAC(key, mac, &row)
		segment := parts[arity-1].Value.Int
		row.PortID = Field[[]byte]{State: Present, Value: sonmpRemotePort(segment, row.Platform.Value)}
		slot, port, sub := parts[0].Value.Int, parts[1].Value.Int, int64(0)
		if arity == 5 {
			sub = parts[2].Value.Int
		}
		label := sonmpPort(slot, port, sub)
		switch {
		case names[string(label)] != 0:
			row.Interface = Field[IfIndex]{State: Present, Value: names[string(label)]}
			row.InterfaceSource = ifName
		case descriptions[string(label)] != 0:
			row.Interface = Field[IfIndex]{State: Present, Value: descriptions[string(label)]}
			row.InterfaceSource = ifDescr
		default:
			row.Interface = layout.InterfaceIndex(slot, port, sub)
			row.Inferred = row.Interface.State == Present
			if row.Inferred {
				row.InterfaceSource = t.primary
			}
		}
		rows = append(rows, row)
	}
	return finishProjection(t, rows)
}

func sonmpPort(slot, port, sub int64) []byte {
	if sub == 0 {
		return fmt.Appendf(nil, "%d.%d", slot, port)
	}
	return fmt.Appendf(nil, "%d.%d.%d", slot, port, sub)
}

func sonmpRemotePort(segment int64, platform string) []byte {
	switch {
	case strings.Contains(strings.ToLower(platform), "accesspoint"):
		return []byte("dp0")
	case strings.Contains(platform, "BayStackE"), strings.Contains(platform, "BayStack1"), strings.Contains(platform, "BayStack2"):
		return []byte("unknown")
	default:
		return sonmpPort(segment>>8&255, segment&255, segment>>16)
	}
}
