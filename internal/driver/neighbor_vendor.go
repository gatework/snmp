package driver

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"

	"github.com/gatework/snmp/internal/neighbors"
)

const (
	// AMAP joins Alcatel connections to nonzero addresses by remote MAC.
	AMAP = neighbors.AMAP
	// EDP reads Extreme neighbors, retaining each VLAN-address index.
	EDP = neighbors.EDP
	// FDP reads the Foundry discovery cache, which may include CDP entries.
	FDP = neighbors.FDP
	// SONMP reads Nortel topology, falling back to the enhanced table.
	SONMP = neighbors.SONMP
	// MNDP reads MikroTik's shared neighbor table. It can also contain LLDP
	// and CDP peers. Cross-protocol deduplication belongs to the consumer.
	MNDP = neighbors.MNDP
)

func readNeighbors(ctx context.Context, r Reader, strategy neighbors.Profile, p NeighborProtocol) (Sample[[]Neighbor], error) {
	switch p {
	case LLDP:
		return lldpNeighbors(ctx, r, strategy.BridgeLLDP)
	case CDP:
		return cdpNeighbors(ctx, r)
	case EDP:
		return edpNeighbors(ctx, r)
	case FDP:
		return fdpNeighbors(ctx, r, strategy.HPFDP)
	case MNDP:
		return mndpNeighbors(ctx, r)
	case AMAP:
		return amapNeighbors(ctx, r)
	case SONMP:
		return sonmpNeighbors(ctx, r, strategy.SONMP)
	default:
		return Sample[[]Neighbor]{Completion: Unsupported}, ErrUnsupported
	}
}

// Attribute each key using its table's compiled INDEX. Do not match string
// prefixes when joining a VLAN or host table to a shorter connection key.
func (t *projection) neighborIndex(sym Symbol, key Index, n int) []IndexPart {
	parts, err := t.directory().DecodeIndex(sym, key)
	if err != nil || len(parts) != n {
		t.invalid(sym, key)
		return nil
	}
	return parts
}

func (t *projection) neighborIP(sym Symbol, key Index) netip.Addr {
	v := cell(t, sym, key, IP)
	if v.State == Present && !v.Value.Is4() {
		t.invalid(sym, key)
		return netip.Addr{}
	}
	if v.Value.IsUnspecified() {
		return netip.Addr{}
	}
	return v.Value
}

func (t *projection) neighborMAC(key Index, sym Symbol, row *Neighbor) {
	v := cell(t, sym, key, MAC)
	row.ChassisID = Field[[]byte]{State: v.State, Value: v.Value}
	if v.State == Present {
		row.ManagementMACs = [][6]byte{[6]byte(v.Value)}
	}
}

func (t *projection) slotPort(key Index, slotSym, portSym Symbol) Field[[]byte] {
	p := t.number(portSym, key)
	if p.State != Present {
		return Field[[]byte]{State: p.State}
	}
	if p.Value == 0 {
		return Field[[]byte]{State: Absent}
	}
	slot := t.number(slotSym, key)
	if slot.State == Invalid || slot.State == Unknown {
		return Field[[]byte]{State: slot.State}
	}
	return Field[[]byte]{State: Present, Value: fmt.Appendf(nil, "%d/%d", slot.Value, p.Value)}
}

func mndpNeighbors(ctx context.Context, r Reader) (Sample[[]Neighbor], error) {
	t := project(ctx, r, mtxrNeighborInterfaceID)
	t.load(ctx, mtxrNeighborIPAddress, mtxrNeighborMACAddress, mtxrNeighborIdentity, mtxrNeighborPlatform)
	if len(t.columns[t.primary].Data) > 0 && t.columns[mtxrNeighborIPAddress].Completion == Unsupported {
		t.issues = append(t.issues, ErrUnsupported)
	}
	var rows []Neighbor
	for _, k := range t.keys() {
		if t.neighborIndex(t.primary, k, 1) == nil {
			continue
		}
		ip := t.neighborIP(mtxrNeighborIPAddress, k)
		if !ip.IsValid() {
			continue
		}
		row := Neighbor{Key: k, Protocol: MNDP, Source: t.primary, InterfaceSource: t.primary,
			Interface: t.port(t.primary, k), Name: t.text(mtxrNeighborIdentity, k), Platform: t.text(mtxrNeighborPlatform, k),
			ManagementAddresses: []netip.Addr{ip}, PortID: Field[[]byte]{State: Absent}, Capabilities: Field[[]byte]{State: Absent}}
		t.neighborMAC(k, mtxrNeighborMACAddress, &row)
		rows = append(rows, row)
	}
	return finishProjection(t, rows)
}

type fdpColumns struct {
	address, addressType, deviceID, devicePort, platform, version, capabilities Symbol
}

func fdpNeighbors(ctx context.Context, r Reader, hp bool) (Sample[[]Neighbor], error) {
	cols := fdpColumns{snFdpCacheAddress, snFdpCacheAddressType, snFdpCacheDeviceID, snFdpCacheDevicePort, snFdpCachePlatform, snFdpCacheVersion, snFdpCacheCapabilities}
	if hp {
		cols = fdpColumns{hpFdpCacheAddress, hpFdpCacheAddressType, hpFdpCacheDeviceID, hpFdpCacheDevicePort, hpFdpCachePlatform, hpFdpCacheVersion, hpFdpCacheCapabilities}
	}
	t := project(ctx, r, cols.address)
	t.load(ctx, cols.addressType, cols.deviceID, cols.devicePort, cols.platform, cols.version, cols.capabilities)
	var rows []Neighbor
	for _, k := range t.keys() {
		parts := t.neighborIndex(t.primary, k, 2)
		if parts == nil {
			continue
		}
		if !portNumber(uint32(parts[0].Value.Int)) {
			t.invalid(t.primary, k)
			continue
		}
		row := Neighbor{Key: k, Protocol: FDP, Source: t.primary, InterfaceSource: t.primary,
			Interface: Field[IfIndex]{State: Present, Value: IfIndex(parts[0].Value.Int)},
			ChassisID: t.octets(cols.deviceID, k),
			Platform:  cell(t, cols.platform, k, interfaceText), Version: cell(t, cols.version, k, interfaceText),
			Capabilities: t.octets(cols.capabilities, k)}
		port := cell(t, cols.devicePort, k, interfaceText)
		row.PortID = Field[[]byte]{State: port.State, Value: []byte(port.Value)}
		t.discoveryIdentity(cols.deviceID, k, &row)
		// Address type 2 and 3 are IPX and AppleTalk, not IP.
		if t.number(cols.addressType, k).Value == 1 {
			if ip := t.neighborIP(cols.address, k); ip.IsValid() {
				row.ManagementAddresses = []netip.Addr{ip}
			}
		}
		rows = append(rows, row)
	}
	return finishProjection(t, rows)
}

func (t *projection) discoveryIdentity(sym Symbol, k Index, row *Neighbor) {
	id := row.ChassisID.Value
	clean := strings.TrimRight(string(id), "\x00\r\n")
	if len(id) == 6 && (clean == "" || strings.ContainsFunc(clean, func(r rune) bool { return r < 32 || r > 126 })) {
		row.ManagementMACs = [][6]byte{[6]byte(id)}
		row.Name = Field[string]{State: Present, Value: net.HardwareAddr(id).String()}
		return
	}
	row.Name = cell(t, sym, k, interfaceText)
}

func edpNeighbors(ctx context.Context, r Reader) (Sample[[]Neighbor], error) {
	t := project(ctx, r, extremeEDPNeighborVLANIPAddress)
	t.load(ctx, extremeEdpNeighborSlot, extremeEdpNeighborPort, extremeEdpNeighborName, extremeEdpNeighborSoftwareVersion)
	var rows []Neighbor
	for _, k := range t.keys() {
		parts := t.neighborIndex(t.primary, k, 3)
		if parts == nil {
			continue
		}
		ip := t.neighborIP(t.primary, k)
		if !ip.IsValid() {
			continue
		}
		// The connection table uses ifIndex + a fixed eight-octet device ID.
		conn := Index(strings.Join(strings.Split(string(k), ".")[:9], "."))
		row := Neighbor{Key: k, Protocol: EDP, Source: t.primary, InterfaceSource: t.primary,
			Interface: Field[IfIndex]{State: Present, Value: IfIndex(parts[0].Value.Int)},
			ChassisID: Field[[]byte]{State: Present, Value: parts[1].Value.Bytes},
			PortID:    t.slotPort(conn, extremeEdpNeighborSlot, extremeEdpNeighborPort),
			Name:      cell(t, extremeEdpNeighborName, conn, interfaceText), Version: cell(t, extremeEdpNeighborSoftwareVersion, conn, interfaceText),
			ManagementAddresses: []netip.Addr{ip}}
		rows = append(rows, row)
	}
	return finishProjection(t, rows)
}

// AMAP.pm bounds the result of the connection-by-address join. Keep one
// native row per connection, with ordered addresses rather than duplicate ports.
func amapNeighbors(ctx context.Context, r Reader) (Sample[[]Neighbor], error) {
	const maxAssociations = 100000
	t := project(ctx, r, aipAMAPLocalPort)
	t.load(ctx, aipAMAPIPAddr, aipAMAPLocalIfIndex, aipAMAPLocalSlot, aipAMAPRemDeviceType, aipAMAPRemHostname)
	byMAC := t.amapHosts()
	var rows []Neighbor
	remaining := maxAssociations
	for _, k := range t.keys() {
		parts := t.neighborIndex(t.primary, k, 3)
		if parts == nil {
			continue
		}
		mac := [6]byte(parts[1].Value.Bytes)
		ips := byMAC[mac]
		if len(ips) == 0 {
			continue
		}
		if len(ips) > remaining {
			t.issues = append(t.issues, ErrBudgetExceeded)
			break
		}
		remaining -= len(ips)
		row := Neighbor{Key: k, Protocol: AMAP, Source: t.primary, InterfaceSource: aipAMAPLocalIfIndex,
			Interface: t.port(aipAMAPLocalIfIndex, k), ChassisID: Field[[]byte]{State: Present, Value: mac[:]},
			PortID: t.slotPort(k, aipAMAPLocalSlot, aipAMAPLocalPort), Name: cell(t, aipAMAPRemHostname, k, interfaceText),
			Platform:       t.enumLabel(aipAMAPRemDeviceType, k, amapDeviceTypes),
			ManagementMACs: [][6]byte{mac}, ManagementAddresses: slices.Clone(ips)}
		rows = append(rows, row)
	}
	return finishProjection(t, rows)
}

func (t *projection) amapHosts() map[[6]byte][]netip.Addr {
	col := t.columns[aipAMAPIPAddr]
	if col.Completion == Unsupported {
		t.issues = append(t.issues, ErrUnsupported)
	}
	byMAC := make(map[[6]byte][]netip.Addr)
	for _, k := range SortedIndices(col.Data) {
		parts := t.neighborIndex(aipAMAPIPAddr, k, 2)
		if parts == nil {
			continue
		}
		ip, ok := netip.AddrFromSlice(parts[1].Value.Bytes)
		if !ok || ip.IsUnspecified() {
			continue
		}
		if t.neighborIP(aipAMAPIPAddr, k) != ip {
			t.invalid(aipAMAPIPAddr, k)
			continue
		}
		mac := [6]byte(parts[0].Value.Bytes)
		byMAC[mac] = append(byMAC[mac], ip)
	}
	return byMAC
}
