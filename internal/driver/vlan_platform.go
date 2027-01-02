package driver

import (
	"context"
	"regexp"

	"github.com/gatework/snmp/internal/model"
	"github.com/gatework/snmp/internal/switching"
)

const (
	rapidVLANMembers  Symbol = "RAPID-CITY::rcVlanPortMembers"
	rapidPVID         Symbol = "RAPID-CITY::rcVlanPortDefaultVlanId"
	rapidType         Symbol = "RAPID-CITY::rcVlanPortType"
	rapidTag          Symbol = "RAPID-CITY::rcVlanPortPerformTagging"
	rapidUntagDefault Symbol = "RAPID-CITY::rcVlanPortUntagDefaultVlan"
	extremeUntagged   Symbol = "EXTREME-VLAN-MIB::extremeVlanOpaqueUntaggedPorts"
	extremeTagged     Symbol = "EXTREME-VLAN-MIB::extremeVlanOpaqueTaggedPorts"
)

func (s switchingDriver) membershipSources() []Symbol {
	q := []Symbol{dot1qVLANCurrentEgressPorts, dot1qVLANStaticEgressPorts}
	switch {
	case s.vlans.source == ieeeDatabase:
		return append([]Symbol{ieeeEgress, ieeeStaticEgress}, q...)
	case s.platform == "layer3.voss":
		return append(q, rapidVLANMembers)
	case s.Members == switching.RapidMembers:
		return append([]Symbol{rapidVLANMembers}, q...)
	case s.platform == "layer3.extreme":
		return append(q, extremeUntagged, extremeTagged)
	default:
		return q
	}
}

// Some Enterprise SONiC builds return a textual hex dump here. Treating the
// ASCII characters as a PortList fabricates ports. There is no catalogued
// native replacement for those agents.
var sonicHexList = regexp.MustCompile(`(?i)^\s*[0-9a-f]{2}(?:\s+[0-9a-f]{2})+\s*$`)

func sonicPortList(v Value) ([]BridgePort, error) {
	if sonicHexList.Match(v.Bytes) {
		return nil, ErrMalformed
	}
	return PortList(v)
}

// rcVlanPortMembers is zero-based: bit N names ifIndex N. No BRIDGE-MIB port
// can be inferred from this number.
func (t *projection) rapidMemberships(ctx context.Context) (Sample[[]Membership], error) {
	t.load(ctx, rapidPVID, rapidType, rapidTag, rapidUntagDefault)
	var rows []Membership
	for _, k := range t.keys() {
		vlan, err := indexParts(k, 1)
		if err != nil || vlan[0] == 0 || vlan[0] > 4094 {
			t.invalid(t.primary, k)
			continue
		}
		bits := t.cell(rapidVLANMembers, k, PortList)
		for _, p := range bits.Value {
			if p == 1 {
				t.invalid(t.primary, k)
				continue
			}
			if len(rows) >= 1<<20 || ctx.Err() != nil {
				t.issues = append(t.issues, ErrIncomplete, ctx.Err())
				return t.finish(rows)
			}
			id := IfIndex(p - 1)
			key := numberKey(uint32(id))
			row := Membership{Index: k, Source: t.primary, VLAN: VLANIndex(vlan[0]), Interface: Field[IfIndex]{State: Present, Value: id}, PVID: t.ingressVLAN(rapidPVID, key)}
			row.Untagged = t.rapidUntagged(key, row)
			rows = append(rows, row)
		}
	}
	return t.finish(rows)
}

func (t *projection) rapidUntagged(k Index, row Membership) Field[bool] {
	mode := model.RapidTagging{PerformTagging: t.number(rapidTag, k)}
	source := rapidTag
	switch {
	case mode.PerformTagging.State == Absent || t.columns[rapidTag].Completion == Unsupported:
		source = rapidType
		mode.PerformTagging.State = Absent
		mode.PortType = t.number(source, k)
	case mode.PerformTagging.State == Present && mode.PerformTagging.Value == 1:
		source = rapidUntagDefault
		mode.UntagDefault = t.number(source, k)
		if mode.UntagDefault.State == Absent || t.columns[source].Completion == Unsupported {
			// Legacy reads use the MIB default (false) for this optional
			// setting. A partial table cannot supply that evidence.
			mode.UntagDefault = Field[uint32]{State: Present, Value: 2}
		}
	}
	untagged := mode.Untagged(row.VLAN, row.PVID)
	if untagged.State == Invalid {
		t.invalid(source, k)
	}
	return untagged
}
