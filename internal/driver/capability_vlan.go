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
		if err != nil || p[1] > 2147483647 {
			t.invalid(t.primary, k)
			continue
		}
		rows = append(rows, VLAN{
			Index: VLANIndex(p[1]), TimeMark: Field[uint32]{State: Present, Value: p[0]},
			DatabaseID: t.databaseID(t.primary, k), Status: t.number(dot1qVLANStatus, k),
			Name: t.text(dot1qVLANStaticName, numberKey(p[1])), Source: t.primary,
		})
	}
	return finishProjection(t, rows)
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
	return finishProjection(t, rows)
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
		if err != nil || p[0] > 2147483647 {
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
	return finishProjection(t, rows)
}

// Membership separates ingress PVID from the two egress bitmaps. An unknown
// Untagged field must not be interpreted as evidence for tagged transmission.
type Membership = switching.Membership

// Memberships returns one record for every egress VLAN and bridge port.
// Current and static tables are never joined across different observations.
func (c *Client) Memberships(ctx context.Context) (Sample[[]Membership], error) {
	ctx = c.operation(ctx)
	var t *projection
	if c.strategy(ctx).switching.vlans.source == ieeeDatabase {
		t = project(ctx, c.reader, ieeeEgress, ieeeStaticEgress, dot1qVLANCurrentEgressPorts, dot1qVLANStaticEgressPorts)
	} else {
		t = project(ctx, c.reader, dot1qVLANCurrentEgressPorts, dot1qVLANStaticEgressPorts)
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
		ports := cell(t, t.primary, k, PortList)
		plain := cell(t, untagged, k, PortList)
		bits := make(map[BridgePort]bool, len(plain.Value))
		for _, p := range plain.Value {
			bits[p] = true
		}
		for _, p := range ports.Value {
			// Limit bitmap expansion independently of the transport row bound.
			if len(rows) >= 1<<20 {
				t.issues = append(t.issues, fmt.Errorf("membership expansion: %w", ErrIncomplete))
				return finishProjection(t, rows)
			}
			row := t.membershipPort(base, p)
			row.Untagged = Field[bool]{State: plain.State, Value: bits[p]}
			rows = append(rows, row)
			delete(bits, p)
		}
		if len(bits) > 0 {
			t.invalid(untagged, k)
		}
	}
	return finishProjection(t, rows)
}

func (t *projection) membershipPort(row Membership, p BridgePort) Membership {
	row.Port = p
	if row.Component.State == Present {
		row.Interface = t.componentInterface(row.Component.Value, uint32(p))
		row.PVID = t.vlanIndex(ieeePVID, componentKey(row.Component.Value, uint32(p)))
		// Aruba CX reports zero when no native VLAN is configured.
		if row.PVID.State == Present && row.PVID.Value == 0 {
			row.PVID.State = Absent
		}
		if row.Interface.State != Present && t.rowIssue == nil {
			t.rowIssue = ErrIncomplete
		}
	} else {
		k := numberKey(uint32(p))
		row.Interface = t.bridgeInterface(k)
		row.PVID = t.vlanIndex(dot1qPvid, k)
	}
	return row
}

func (t *projection) membershipKey(k Index) (Membership, bool) {
	row := Membership{Source: t.primary}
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
	if err != nil || p[n-1] > 2147483647 || component && p[n-2] == 0 {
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

func (t *projection) vlanIndex(sym Symbol, idx Index) Field[VLANIndex] {
	n := t.number(sym, idx)
	if n.Value > 2147483647 {
		t.invalid(sym, idx)
		return Field[VLANIndex]{State: Invalid}
	}
	return Field[VLANIndex]{Value: VLANIndex(n.Value), State: n.State}
}
