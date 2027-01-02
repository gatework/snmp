package snmp

import (
	"context"
	"net"
	"net/netip"

	"github.com/gatework/snmp/internal/accessline"
	"github.com/gatework/snmp/internal/driver"
	"github.com/gatework/snmp/internal/identify"
	"github.com/gatework/snmp/internal/indexcodec"
	"github.com/gatework/snmp/internal/inventory"
	"github.com/gatework/snmp/internal/model"
	"github.com/gatework/snmp/internal/neighbors"
	"github.com/gatework/snmp/internal/ports"
	"github.com/gatework/snmp/internal/protocol"
	"github.com/gatework/snmp/internal/query"
	"github.com/gatework/snmp/internal/routing"
	"github.com/gatework/snmp/internal/switching"
	"github.com/gatework/snmp/internal/wireless"
)

// ADSLChannel associates central (ATUC) and remote (ATUR) values by ifIndex.
type ADSLChannel = accessline.ADSLChannel

// ADSLStats records one transceiver's channel counters. Current and
// previous transmit rates are in bits per second. Fast channels need not
// report interleave delay.
type ADSLStats = accessline.ADSLStats

// AccessPort uses the IEEE8021-PAE-MIB InterfaceIndex syntax.
type AccessPort = ports.AccessPort

// Association retains the original station row. Aruba controller rows
// include IP in the key and a station may have several simultaneous rows.
type Association = wireless.Association

// BridgeID contains the priority and MAC portions of an STP bridge ID.
type BridgeID = switching.BridgeID

// BridgePort identifies a bridge port independently of ifIndex.
type BridgePort = model.BridgePort

// Config describes a single UDP target. The target is a hostname or unbracketed
// IP address. Set Community for v1/v2c or V3 for v3. Credentials are omitted
// from formatted values and JSON.
type Config = protocol.Config

// Counter preserves the precision of one IF-MIB counter. Width is in bits.
type Counter = ports.Counter

// DOCSISHeadend retains independent observations. A registration ID and
// a legacy status index are separate namespaces even when numerically equal.
type DOCSISHeadend = accessline.DOCSISHeadend

// DOCSISModemStatus is an entry in DOCS-IF-MIB's CMTS status table.
// Channel index zero is a reported unknown interface. AddressType 0 with
// an empty address is a legitimate modem without an assigned address.
type DOCSISModemStatus = accessline.DOCSISModemStatus

// DOCSISRegistration is a DOCS-IF3-MIB registration row. MACDomain
// can be a reported zero when the CMTS has no assigned interface.
type DOCSISRegistration = accessline.DOCSISRegistration

// Entity is a physical component. Parent zero denotes a root component.
type Entity = inventory.Entity

// EntityAlias identifies a port in one logical context of a physical entity.
// A zero logical index denotes the default mapping.
type EntityAlias = inventory.EntityAlias

// Evidence provides additional previously observed facts.
type Evidence = identify.Evidence

// FDBIndex combines a filtering database identifier and MAC address.
type FDBIndex = switching.FDBIndex

// ForwardingEntry retains the source table and original suffix, including
// vendor-specific VSI and VLAN fields. A shared FDB can have several VLANs.
type ForwardingEntry = switching.ForwardingEntry

// IPAddress represents one interface address in the client's management
// context. Prefix is the associated network, distinct from the host address.
type IPAddress = routing.IPAddress

// Identity is the minimal set of identification inputs.
type Identity = identify.Identity

// IfIndex identifies an interface within a single management context.
type IfIndex = model.IfIndex

// IndexPart is a named SMI INDEX component. Octet strings preserve exact
// bytes. Internet address families and any zone suffixes remain distinct.
type IndexPart = indexcodec.Part

// Instance describes a VRF advertised by the current management context.
// Name is the raw instance name, including the empty default name. RD and
// route targets are opaque octet strings to support both binary and text.
type Instance = routing.Instance

// InterfaceCounters is a raw snapshot. Rates require a second observation
// and a check for counter discontinuity and device restart.
type InterfaceCounters = ports.InterfaceCounters

// Inventory separates the verified chassis serial from a private candidate.
type Inventory = model.Inventory

// LinkGroup is one aggregation interface with its member interfaces.
type LinkGroup = switching.LinkGroup

// Membership separates ingress PVID from the two egress bitmaps. An unknown
// Untagged field must not be interpreted as evidence for tagged transmission.
type Membership = switching.Membership

// Neighbor retains the original protocol-specific identity. Chassis and
// port identifiers can be binary, so they are not coerced into text.
type Neighbor = neighbors.Neighbor

// NeighborBinding is one ARP or neighbor-discovery entry. PhysicalAddress
// may be empty while resolution is in progress or non-Ethernet in length.
type NeighborBinding = routing.NeighborBinding

// NeighborProtocol selects a neighbor discovery protocol.
type NeighborProtocol = neighbors.NeighborProtocol

// PortState retains numeric IANA types and status codes, including codes
// unknown to this library. Physical addresses need not be Ethernet MACs.
type PortState = ports.PortState

// PowerPort reports PSE port data. Class is the IEEE class number. Group
// power is shared across ports and must not be added once per port.
type PowerPort = ports.PowerPort

// Profile identifies the matched class and rule, independent of feature support.
type Profile = identify.Profile

// Radio is an IEEE802dot11 interface or a controller-managed AP radio.
// Channel preserves vendor suffixes such as bandwidth and channel modifiers.
type Radio = wireless.Radio

// RemoteIndex represents a versioned LLDP remote entry.
type RemoteIndex = neighbors.RemoteIndex

// Route retains the whole path index to distinguish equal-cost next hops.
// An interface value of zero is valid for routes with no outgoing interface.
type Route = routing.Route

// Sensor preserves the integer measurement, decimal scale and precision from
// ENTITY-SENSOR-MIB. Status and units distinguish unavailable readings from zero.
type Sensor = inventory.Sensor

// ServiceBinding describes an L2 VNI in one overlay instance.
type ServiceBinding = switching.ServiceBinding

// System describes a device's observed SNMPv2-MIB system group.
type System = driver.System

// TrafficCounters records one direction of interface traffic.
type TrafficCounters = ports.TrafficCounters

// TreePort is one spanning-tree port in a particular component and instance.
// An MST port number is meaningful only inside its component.
type TreePort = switching.TreePort

// V3Config selects USM security according to the specified protocols. Supply
// a protocol and passphrase together. Privacy requires authentication.
// Omit both pairs to request noAuthNoPriv explicitly with only Username.
type V3Config = protocol.V3Config

// VLAN preserves the VLAN index separately from the filtering database.
// Domain is populated only for CISCO-VTP-MIB.
type VLAN = switching.VLAN

// Version identifies an SNMP protocol version for Dial.
type Version = protocol.Version

// Protocol versions and link discovery protocols.
const (
	Version1  = driver.Version1
	Version2c = driver.Version2c
	Version3  = driver.Version3
	LLDP      = neighbors.LLDP
	CDP       = neighbors.CDP
	AMAP      = neighbors.AMAP
	EDP       = neighbors.EDP
	FDP       = neighbors.FDP
	SONMP     = neighbors.SONMP
	MNDP      = neighbors.MNDP
)

// Transport errors can be matched with errors.Is.
var (
	ErrClosed         = driver.ErrClosed
	ErrBudgetExceeded = driver.ErrBudgetExceeded
	ErrTransport      = driver.ErrTransport
)

// Resolver supplies complete scalar instances or column roots. Catalog and Registry implement it.
type Resolver = query.Resolver

// Decoder converts one raw value.
type Decoder[T any] = query.Decoder[T]

// Scalar names a single instance and its decoder.
type Scalar[T any] = query.Scalar[T]

// Column names a table column and its decoder.
type Column[T any] = query.Column[T]

// Get reads a named scalar instance.
func Get[T any](ctx context.Context, r Reader, reg Resolver, s Scalar[T]) (Field[T], error) {
	return query.Get(ctx, r, reg, s)
}

// ReadColumn preserves valid rows even if the walk is interrupted.
func ReadColumn[T any](ctx context.Context, r Reader, reg Resolver, s Column[T]) (Sample[map[Index]Field[T]], error) {
	return query.ReadColumn(ctx, r, reg, s)
}

// Match classifies an identity without contacting a device.
func Match(in Identity) (Profile, error) { return MatchWith(in, Evidence{}) }

// MatchWith classifies an identity using extra observations.
func MatchWith(in Identity, evidence Evidence) (Profile, error) {
	p, err := driver.Identify(in, evidence)
	return p.Profile, err
}

// ParseIfIndex decodes a single positive signed-32-bit interface identifier.
func ParseIfIndex(idx Index) (IfIndex, error) { return driver.ParseIfIndex(idx) }

// ParseFDBIndex checks all six octets of a Q-BRIDGE index.
func ParseFDBIndex(idx Index) (FDBIndex, error) { return driver.ParseFDBIndex(idx) }

// ParseRemoteIndex decodes a v1 or v2 LLDP suffix without losing the agent identifier.
func ParseRemoteIndex(idx Index, v2 bool) (RemoteIndex, error) {
	return driver.ParseRemoteIndex(idx, v2)
}

// PortList interprets Q-BRIDGE PortList in MSB-first order. The first bit
// names bridge port 1. A bridge port is not an IF-MIB ifIndex.
func PortList(v Value) ([]BridgePort, error) { return driver.PortList(v) }

// FDBVLANs groups dot1qVlanFdbId rows by filtering database ID.
// It accepts local VLAN indexes above 4095 and rejects reserved indexes 0 and 4095.
// The caller must pass a single coherent observation window.
func FDBVLANs(rows map[Index]uint32) (map[FDBID][]VLANIndex, error) { return driver.FDBVLANs(rows) }

// Text decodes UTF-8 octets and substitutes spaces for control characters.
func Text(v Value) (string, error) { return query.Text(v) }

// MAC decodes a six-octet address into an independent byte slice.
func MAC(v Value) (net.HardwareAddr, error) { return query.MAC(v) }

// IP decodes either a four-octet or a sixteen-octet address.
func IP(v Value) (netip.Addr, error) { return query.IP(v) }

// Uint64 accepts unsigned values and nonnegative integers without a floating point conversion.
func Uint64(v Value) (uint64, error) { return query.Uint64(v) }

// ChassisSerial selects a root or chassis serial, preferring explicit values
// and then the lowest numeric component ID. Check sample coverage first.
func ChassisSerial(entities []Entity) Field[string] { return inventory.ChassisSerial(entities) }

// DecodeIndex splits a complete canonical suffix using the pinned INDEX,
// AUGMENTS, SIZE and IMPLIED declarations for a numeric column root. It returns
// ErrUnsupported when no layout exists and ErrMalformed for invalid suffixes.
func DecodeIndex(column OID, index Index) ([]IndexPart, error) {
	return indexcodec.Decode(string(column), index)
}
