package driver

import (
	"context"
	"math"
)

// A slot bitmap identifies an interface, not a bridge port. EXOS stacks
// reserve a block of 1000 ifIndexes per slot. Standalone agents report
// ifIndex 1 and use a unit slot offset. Validate every resulting instance.
func (t *projection) extremeMemberships(ctx context.Context) (Sample[[]Membership], error) {
	t.load(ctx, extremeTagged, extremeUntagged, extremeVLANID, ifIndex)
	keys := make(map[Index]bool)
	for _, s := range []Symbol{extremeTagged, extremeUntagged} {
		for k := range t.columns[s].Data {
			keys[k] = true
		}
	}
	var rows []Membership
	if t.columns[ifIndex].Completion != Complete && len(keys) > 0 {
		t.issues = append(t.issues, ErrIncomplete)
		return t.finish(rows)
	}
	factor := uint64(1000)
	if t.number(ifIndex, "1").Value == 1 {
		factor = 1
	}
	for _, k := range SortedIndices(keys) {
		parts, err := indexParts(k, 2)
		if err != nil || !portNumber(parts[0]) {
			t.invalid(t.primary, k)
			continue
		}
		vlan := t.extremeVLAN(parts[0])
		if vlan.State != Present {
			continue
		}
		bitmap := extremeBitmap{untagged: t.cell(extremeUntagged, k, PortList).Value, tagged: t.cell(extremeTagged, k, PortList).Value}
		for len(bitmap.untagged)+len(bitmap.tagged) > 0 {
			if ctx.Err() != nil || len(rows) >= 1<<20 {
				t.issues = append(t.issues, ErrIncomplete, ctx.Err())
				return t.finish(rows)
			}
			p, source, plain := bitmap.next()
			if plain.State == Invalid {
				t.invalid(extremeTagged, k)
			}
			n := factor*uint64(parts[1]) + uint64(p)
			if n > math.MaxInt32 || t.number(ifIndex, numberKey(uint32(n))).Value != uint32(n) {
				t.invalid(source, k)
				continue
			}
			rows = append(rows, Membership{Index: k, Source: source, VLAN: vlan.Value, Interface: Field[IfIndex]{State: Present, Value: IfIndex(n)}, Untagged: plain})
		}
	}
	return t.finish(rows)
}

// Both PortLists are sorted. Merge them once, retaining the conflict if a
// port appears in both lists instead of silently preferring one source.
type extremeBitmap struct{ untagged, tagged []BridgePort }

func (b *extremeBitmap) next() (BridgePort, Symbol, Field[bool]) {
	if len(b.untagged) == 0 || len(b.tagged) > 0 && b.tagged[0] < b.untagged[0] {
		p := b.tagged[0]
		b.tagged = b.tagged[1:]
		return p, extremeTagged, Field[bool]{State: Present}
	}
	p := b.untagged[0]
	b.untagged = b.untagged[1:]
	if len(b.tagged) > 0 && b.tagged[0] == p {
		b.tagged = b.tagged[1:]
		return p, extremeUntagged, Field[bool]{State: Invalid}
	}
	return p, extremeUntagged, Field[bool]{State: Present, Value: true}
}
