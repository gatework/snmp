package driver

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/gatework/snmp/internal/capability"
	"github.com/gatework/snmp/internal/neighbors"
	"github.com/gatework/snmp/internal/query"
)

// NeighborProtocol selects a neighbor discovery protocol.
type NeighborProtocol = neighbors.NeighborProtocol

const (
	// LLDP selects LLDP-MIB with an LLDP-V2-MIB fallback.
	LLDP = neighbors.LLDP
	// CDP explicitly selects CISCO-CDP-MIB.
	CDP = neighbors.CDP
)

// Neighbor retains the original protocol-specific identity. Chassis and
// port identifiers can be binary, so they are not coerced into text.
type Neighbor = neighbors.Neighbor

// Neighbors defaults to the active driver's protocols.
// Explicit protocols are read once in the
// requested order. Keys from distinct protocols are never deduplicated.
func (c *Client) Neighbors(ctx context.Context, protocols ...NeighborProtocol) (Sample[[]Neighbor], error) {
	ctx = c.operation(ctx)
	strategy := c.strategy(ctx)
	if len(protocols) == 0 {
		protocols = strategy.Neighbors
	}
	var requested []NeighborProtocol
	for _, p := range protocols {
		if !slices.Contains([]NeighborProtocol{LLDP, CDP, AMAP, EDP, FDP, SONMP, MNDP}, p) {
			return Sample[[]Neighbor]{Completion: Unsupported}, fmt.Errorf("protocol %q: %w", p, ErrUnsupported)
		}
		if !slices.Contains(requested, p) {
			requested = append(requested, p)
		}
	}
	var out Sample[[]Neighbor]
	var issues []error
	for i, p := range requested {
		rows, err := readNeighbors(ctx, c.reader, strategy.neighbor, p)
		if i == 0 {
			out = rows
		} else {
			out.Data = append(out.Data, rows.Data...)
			if rows.Completion != out.Completion {
				out.Completion = Partial
			}
		}
		if err != nil {
			issues = append(issues, fmt.Errorf("%s: %w", p, err))
		}
	}
	if out.Completion == Partial {
		issues = append(issues, ErrIncomplete)
	}
	return out, errors.Join(issues...)
}

func cdpNeighbors(ctx context.Context, reader Reader) (Sample[[]Neighbor], error) {
	t := project(ctx, reader, cdpCacheDeviceID)
	t.load(ctx, cdpCacheDevicePort, cdpCacheAddress, cdpCacheAddressType, cdpCachePlatform, cdpCacheCapabilities, cdpCacheVersion)
	var rows []Neighbor
	for _, k := range t.keys() {
		p, err := indexParts(k, 2)
		if err != nil || !portNumber(p[0]) || p[1] == 0 {
			t.invalid(t.primary, k)
			continue
		}
		row := Neighbor{
			Key: k, Protocol: CDP, Source: t.primary, InterfaceSource: t.primary,
			Interface: Field[IfIndex]{State: Present, Value: IfIndex(p[0])},
			ChassisID: t.octets(cdpCacheDeviceID, k), PortID: t.octets(cdpCacheDevicePort, k),
			Platform: t.cell(cdpCachePlatform, k, interfaceText), Version: t.cell(cdpCacheVersion, k, interfaceText), Capabilities: t.octets(cdpCacheCapabilities, k),
		}
		t.discoveryIdentity(cdpCacheDeviceID, k, &row)
		family := t.number(cdpCacheAddressType, k)
		if family.State == Absent || family.Value == 1 || family.Value == 20 {
			addr := t.cell(cdpCacheAddress, k, IP)
			if addr.State == Present {
				if addr.Value.Is4() != (family.Value == 1 || family.State == Absent) {
					t.invalid(cdpCacheAddress, k)
				} else {
					row.ManagementAddresses = []netip.Addr{addr.Value}
				}
			}
		}
		rows = append(rows, row)
	}
	return t.finish(rows)
}

type lldpColumns struct {
	chassisType, port, portType, name, management, platform, capabilities, portDesc Symbol
}

// Both LLDP MIBs define chassis and port identifiers as 1..255 octets.
// Keep binary identities intact and reject invalid evidence before joining.
func lldpIdentifier(v Value) ([]byte, error) {
	if len(v.Bytes) == 0 || len(v.Bytes) > 255 {
		return nil, ErrMalformed
	}
	return capOctets(v)
}

func lldpNeighbors(ctx context.Context, reader Reader, strategy neighbors.Profile) (Sample[[]Neighbor], error) {
	t := project(ctx, reader, lldpRemChassisID, lldpV2RemChassisID)
	v2 := t.primary == lldpV2RemChassisID
	cols := lldpColumns{lldpRemChassisIDSubtype, lldpRemPortID, lldpRemPortIDSubtype, lldpRemSysName, lldpRemManAddrIfSubtype, lldpRemSysDesc, lldpRemSysCapSupported, lldpRemPortDesc}
	if v2 {
		cols = lldpColumns{lldpV2RemChassisIDSubtype, lldpV2RemPortID, lldpV2RemPortIDSubtype, lldpV2RemSysName, lldpV2RemManAddrIfSubtype, lldpV2RemSysDesc, lldpV2RemSysCapSupported, lldpV2RemPortDesc}
	}
	enabled := Symbol("LLDP-MIB::lldpRemSysCapEnabled")
	if v2 {
		enabled = "LLDP-V2-MIB::lldpV2RemSysCapEnabled"
	}
	t.load(ctx, enabled, cols.chassisType, cols.port, cols.portType, cols.name, cols.management, cols.platform, cols.capabilities, cols.portDesc)
	var nearest map[uint32]Field[bool]
	if v2 {
		nearest = t.nearestAgents(ctx)
	}
	var rows []Neighbor
	byKey := make(map[Index]int)
	for _, k := range t.keys() {
		remote, err := ParseRemoteIndex(k, v2)
		if err != nil || !portNumber(remote.Port) || v2 && remote.Agent == 0 {
			t.invalid(t.primary, k)
			continue
		}
		byKey[k] = len(rows)
		rows = append(rows, Neighbor{
			Key: k, Protocol: LLDP, Source: t.primary, Remote: remote, NearestBridge: nearest[remote.Agent], EnabledCapabilities: t.octets(enabled, k),
			Name: t.cell(cols.name, k, interfaceText), Platform: t.cell(cols.platform, k, interfaceText), Capabilities: t.octets(cols.capabilities, k), PortDescription: t.cell(cols.portDesc, k, interfaceText),
			ChassisID: t.cell(t.primary, k, lldpIdentifier), PortID: t.cell(cols.port, k, lldpIdentifier),
			ChassisSubtype: t.number(cols.chassisType, k), PortSubtype: t.number(cols.portType, k),
		})
	}
	t.resolveLLDPPorts(ctx, rows, v2, strategy.BridgeLLDP)
	t.managementAddresses(rows, byKey, cols.management, v2, strategy.SplitTimeMark)
	return t.finish(rows)
}

// LLDPv2 can report several agents per local port. An unverified mapping
// must not silently turn all their observations into nearest-bridge ones.
func (t *projection) nearestAgents(ctx context.Context) map[uint32]Field[bool] {
	t.load(ctx, lldpV2DestMACAddress)
	dest := t.columns[lldpV2DestMACAddress]
	if dest.Completion != Complete {
		return nil
	}
	result := make(map[uint32]Field[bool], len(dest.Data))
	found := false
	for _, k := range SortedIndices(dest.Data) {
		p, err := indexParts(k, 1)
		mac := t.cell(lldpV2DestMACAddress, k, MAC)
		nearest := bytes.Equal(mac.Value, []byte{1, 128, 194, 0, 0, 14})
		if err != nil || p[0] == 0 || nearest && found {
			t.invalid(lldpV2DestMACAddress, k)
			return nil
		}
		if mac.State != Present {
			return nil
		}
		result[p[0]] = Field[bool]{State: Present, Value: nearest}
		found = found || nearest
	}
	return result
}

func (t *projection) reverseInterfaces(sym Symbol) map[string]IfIndex {
	out := make(map[string]IfIndex)
	if t.columns[sym].Completion != Complete {
		return out
	}
	for k := range t.columns[sym].Data {
		i, err := ParseIfIndex(k)
		if err != nil {
			t.invalid(sym, k)
			continue
		}
		// Display normalization can collapse two distinct interface keys.
		name := t.cell(sym, k, query.RawText)
		if name.State != Present || name.Value == "" {
			continue
		}
		if _, exists := out[name.Value]; exists {
			out[name.Value] = 0
		} else {
			out[name.Value] = i
		}
	}
	return out
}

func (t *projection) resolveLLDPPorts(ctx context.Context, rows []Neighbor, v2, bridgePorts bool) {
	if v2 {
		for i := range rows {
			rows[i].Interface = Field[IfIndex]{State: Present, Value: IfIndex(rows[i].Remote.Port)}
			rows[i].InterfaceSource = t.primary
		}
		return
	}
	if bridgePorts {
		t.load(ctx, dot1dBasePortIfIndex)
		for i := range rows {
			rows[i].Interface = t.bridgeInterface(numberKey(rows[i].Remote.Port))
			rows[i].InterfaceSource = dot1dBasePortIfIndex
		}
		return
	}
	t.load(ctx, lldpLocPortDesc, ifDescr, ifAlias, lldpLocPortID, ifName)
	descs, aliases, names := t.reverseInterfaces(ifDescr), t.reverseInterfaces(ifAlias), t.reverseInterfaces(ifName)
	for i := range rows {
		row := &rows[i]
		k := numberKey(row.Remote.Port)
		desc := t.cell(lldpLocPortDesc, k, query.RawText).Value
		id := string(t.cell(lldpLocPortID, k, lldpIdentifier).Value)
		match := func(index map[string]IfIndex, key string, sym Symbol) {
			n, ok := index[key]
			if !ok || row.Interface.State == Invalid {
				return
			}
			if n == 0 || row.Interface.State == Present && n != row.Interface.Value {
				row.Interface = Field[IfIndex]{State: Invalid}
				row.InterfaceSource = ""
				return
			}
			if row.Interface.State == Unknown {
				row.Interface = Field[IfIndex]{State: Present, Value: n}
				row.InterfaceSource = sym
			}
		}
		match(descs, desc, ifDescr)
		match(aliases, desc, ifAlias)
		match(names, id, ifName)
		match(descs, id, ifDescr)
		if row.Interface.State == Unknown {
			row.Interface = Field[IfIndex]{State: Present, Value: IfIndex(row.Remote.Port)}
			row.InterfaceSource = t.primary
			row.Inferred = true
		}
	}
}

func (t *projection) managementAddresses(rows []Neighbor, byKey map[Index]int, sym Symbol, v2, splitTime bool) {
	n := 3
	if v2 {
		n = 4
	}
	if splitTime && !v2 && t.columns[t.primary].Completion == Complete && t.columns[sym].Completion == Complete && len(t.issues) == 0 && t.rowIssue == nil {
		t.matchManagementTimes(rows, byKey, sym)
	}
	for _, k := range SortedIndices(t.columns[sym].Data) {
		subtype := t.number(sym, k)
		if subtype.State != Present || subtype.Value < 1 || subtype.Value > 3 {
			t.invalid(sym, k)
			continue
		}
		parts := strings.Split(string(k), ".")
		arcs, ok := capability.Arcs(string(k))
		if !ok || len(arcs) < n+2 {
			t.invalid(sym, k)
			continue
		}
		remote := Index(strings.Join(parts[:n], "."))
		i, ok := byKey[remote]
		if !ok {
			continue
		}
		a := arcs[n:]
		if a[0] == 6 {
			mac, valid := capability.Bytes(a[2:])
			if !valid || a[1] != 6 || len(mac) != 6 {
				t.invalid(sym, k)
				continue
			}
			rows[i].ManagementKey, rows[i].ManagementInferred = remote, remote != rows[i].Key
			rows[i].ManagementMACs = append(rows[i].ManagementMACs, [6]byte(mac))
			continue
		}
		if a[0] != 1 && a[0] != 2 {
			continue
		}
		ip, _, ok := capability.Address(a)
		if !ok {
			t.invalid(sym, k)
			continue
		}
		rows[i].ManagementKey, rows[i].ManagementInferred = remote, remote != rows[i].Key
		rows[i].ManagementAddresses = append(rows[i].ManagementAddresses, ip)
	}
}
