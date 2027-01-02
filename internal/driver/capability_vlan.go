package driver

import (
	"context"
	"fmt"

	"github.com/gatework/snmp/internal/switching"
)

// VLAN preserves the VLAN index separately from the filtering database.
// Domain is populated only for CISCO-VTP-MIB.
type VLAN = switching.VLAN

// VLANs uses the current VLAN table with static names, falling back to the
// static table on agents without current rows. Vendor tables require Discover.
func (c *Client) VLANs(ctx context.Context) (Sample[[]VLAN], error) {
	ctx = c.operation(ctx)
	return c.strategy(ctx).switching.vlans.read(c, ctx)
}

func (c *Client) componentVLANs(ctx context.Context) (Sample[[]VLAN], error) {
	t := project(ctx, c.reader, ieeeDatabase, ieeeVLANName)
	if len(t.columns[t.primary].Data) > 0 || len(t.issues) > 0 {
		return t.ieeeVLANs(ctx)
	}
	return c.standardVLANs(ctx)
}

func (c *Client) ciscoVLANs(ctx context.Context) (Sample[[]VLAN], error) {
	t := project(ctx, c.reader, vtpVLANName)
	if len(t.columns[t.primary].Data) > 0 || len(t.issues) > 0 {
		return t.vtpVLANs()
	}
	return c.standardVLANs(ctx)
}

func (c *Client) standardVLANs(ctx context.Context) (Sample[[]VLAN], error) {
	t := project(ctx, c.reader, dot1qVLANFdbID, dot1qVLANStaticName)
	if t.primary == dot1qVLANStaticName {
		return t.simpleVLANs("")
	}
	t.load(ctx, dot1qVLANStaticName, dot1qVLANStatus)
	var rows []VLAN
	for _, k := range t.keys() {
		p, err := indexParts(k, 2)
		if err != nil || !switching.ValidVLANIndex(p[1]) {
			t.invalid(t.primary, k)
			continue
		}
		rows = append(rows, VLAN{
			Index: VLANIndex(p[1]), TimeMark: Field[uint32]{State: Present, Value: p[0]},
			DatabaseID: t.databaseID(t.primary, k), Status: t.number(dot1qVLANStatus, k),
			Name: t.text(dot1qVLANStaticName, numberKey(p[1])), Source: t.primary,
		})
	}
	return t.finish(rows)
}

func (t *projection) vtpVLANs() (Sample[[]VLAN], error) {
	var rows []VLAN
	for _, k := range t.keys() {
		p, err := indexParts(k, 2)
		if err != nil || p[1] > 4094 || p[1] == 0 {
			t.invalid(t.primary, k)
			continue
		}
		rows = append(rows, VLAN{Index: VLANIndex(p[1]), Domain: Field[uint32]{State: Present, Value: p[0]}, Name: t.text(t.primary, k), Source: t.primary})
	}
	return t.finish(rows)
}

func (c *Client) tpLinkVLANs(ctx context.Context) (Sample[[]VLAN], error) {
	return project(ctx, c.reader, dot1qVLANDescription, dot1qVLANStaticName).simpleVLANs("")
}

func (c *Client) h3cVLANs(ctx context.Context) (Sample[[]VLAN], error) {
	t := project(ctx, c.reader, dot1qVLANStaticName)
	t.load(ctx, hh3cdot1qVLANName)
	return t.simpleVLANs(hh3cdot1qVLANName)
}

func (t *projection) simpleVLANs(override Symbol) (Sample[[]VLAN], error) {
	var rows []VLAN
	for _, k := range t.keys() {
		p, err := indexParts(k, 1)
		if err != nil || !switching.ValidVLANIndex(p[0]) || t.primary == dot1qVLANDescription && p[0] > 4094 {
			t.invalid(t.primary, k)
			continue
		}
		row := VLAN{Index: VLANIndex(p[0]), Name: t.text(t.primary, k), Source: t.primary}
		if override != "" {
			if v := t.text(override, k); v.State == Present && v.Value != "" {
				row.Name = v
				row.Source = override
			}
		}
		rows = append(rows, row)
	}
	return t.finish(rows)
}

// Membership separates ingress PVID from the two egress bitmaps. An unknown
// Untagged field must not be interpreted as evidence for tagged transmission.
type Membership = switching.Membership

// Memberships returns one record for every egress VLAN and bridge port.
// Current and static tables are never joined across different observations.
func (c *Client) Memberships(ctx context.Context) (Sample[[]Membership], error) {
	ctx = c.Observation(ctx)
	return c.membershipProjection(ctx).memberships(ctx)
}

func (c *Client) membershipProjection(ctx context.Context) *projection {
	policy := c.strategy(ctx).switching
	sources := policy.membershipSources()
	t := project(ctx, c.reader, sources[0], sources[1:]...)
	if policy.platform == "layer3.sonic" {
		t.bridgeResolver = sonicBridge{c.Directory}
	}
	return t
}

func (t *projection) memberships(ctx context.Context) (Sample[[]Membership], error) {
	switch t.primary {
	case rapidVLANMembers:
		return t.rapidMemberships(ctx)
	case extremeUntagged, extremeTagged:
		return t.extremeMemberships(ctx)
	}
	decode := PortList
	if t.bridgeResolver != nil {
		decode = sonicPortList
	}
	untagged := map[Symbol]Symbol{ieeeEgress: ieeeUntagged, ieeeStaticEgress: ieeeStaticUntagged, dot1qVLANCurrentEgressPorts: dot1qVLANCurrentUntaggedPorts, dot1qVLANStaticEgressPorts: dot1qVLANStaticUntaggedPorts}[t.primary]
	if t.primary == ieeeEgress || t.primary == ieeeStaticEgress {
		t.load(ctx, untagged, ieeePortInterface, ieeePVID)
	} else {
		t.load(ctx, untagged, dot1dBasePortIfIndex, dot1qPvid)
	}
	var rows []Membership
	for _, k := range t.keys() {
		if err := ctx.Err(); err != nil {
			t.issues = append(t.issues, err)
			break
		}
		base, ok := t.membershipKey(k)
		if !ok {
			continue
		}
		ports := t.cell(t.primary, k, decode)
		plain := t.cell(untagged, k, decode)
		bitmap := t.raw(untagged, k).Value.Bytes
		remaining := len(plain.Value)
		for _, p := range ports.Value {
			// Limit bitmap expansion independently of the transport row bound.
			if len(rows) >= 1<<20 {
				t.issues = append(t.issues, fmt.Errorf("membership expansion: %w", ErrIncomplete))
				return t.finish(rows)
			}
			row := t.membershipPort(base, p)
			row.Untagged.State = plain.State
			if plain.State == Present {
				var err error
				row.Untagged, err = portListMember(bitmap, p)
				if err != nil {
					t.invalid(untagged, k)
				} else if row.Untagged.Value {
					remaining--
				}
			}
			rows = append(rows, row)
		}
		if remaining > 0 {
			t.invalid(untagged, k)
		}
	}
	return t.finish(rows)
}

func (t *projection) membershipPort(row Membership, p BridgePort) Membership {
	row.Port = p
	if row.Component.State == Present {
		row.Interface = t.componentInterface(row.Component.Value, uint32(p))
		row.PVID = t.ingressVLAN(ieeePVID, componentKey(row.Component.Value, uint32(p)))
		if row.Interface.State != Present && t.rowIssue == nil {
			t.rowIssue = ErrIncomplete
		}
	} else {
		k := numberKey(uint32(p))
		row.Interface = t.bridgeInterface(k)
		row.PVID = t.ingressVLAN(dot1qPvid, k)
	}
	return row
}

func (t *projection) membershipKey(k Index) (Membership, bool) {
	row := Membership{Index: k, Source: t.primary}
	current := t.primary == dot1qVLANCurrentEgressPorts || t.primary == ieeeEgress || t.primary == ieeeDatabase
	component := t.primary == ieeeEgress || t.primary == ieeeStaticEgress || t.primary == ieeeDatabase || t.primary == ieeeVLANName
	n := 1
	if current {
		n++
	}
	if component {
		n++
	}
	p, err := indexParts(k, n)
	if err != nil || !switching.ValidVLANIndex(p[n-1]) || component && p[n-2] == 0 {
		t.invalid(t.primary, k)
		return row, false
	}
	row.VLAN = VLANIndex(p[n-1])
	if current {
		row.TimeMark = Field[uint32]{State: Present, Value: p[0]}
	}
	if component {
		row.Component = Field[uint32]{State: Present, Value: p[n-2]}
	}
	return row, true
}

func (t *projection) bridgeInterface(port Index) Field[IfIndex] {
	idx := t.port(dot1dBasePortIfIndex, port)
	if idx.State != Present && t.rowIssue == nil {
		t.rowIssue = fmt.Errorf("%s.%s: %w", dot1dBasePortIfIndex, port, ErrIncomplete)
	}
	return idx
}

func (t *projection) databaseID(sym Symbol, idx Index) Field[FDBID] {
	n := t.number(sym, idx)
	return Field[FDBID]{Value: FDBID(n.Value), State: n.State}
}
