package snmp

import (
	"context"
	"net"

	"github.com/gatework/snmp/internal/driver"
	"github.com/gatework/snmp/internal/model"
	"github.com/gatework/snmp/internal/switching"
)

// Switching reads bridge, VLAN and link-layer state.
type Switching struct{ d *Device }

// VLANID identifies an IEEE 802.1Q VLAN.
type VLANID = model.VLANID

// FDBID identifies a filtering database, which may serve several VLANs.
type FDBID = switching.FDBID

// VLANIndex identifies an observed VLAN, including device-local indexes.
type VLANIndex = switching.VLANIndex

// FDBStatus describes the origin of a forwarding entry.
type FDBStatus = switching.FDBStatus

// FDB status values. Only FDBLearned is evidence of dynamic learning.
const (
	FDBOther      = switching.FDBOther
	FDBInvalid    = switching.FDBInvalid
	FDBLearned    = switching.FDBLearned
	FDBSelf       = switching.FDBSelf
	FDBManagement = switching.FDBManagement
)

// VLANSet is an immutable, sorted set of observed VLAN indexes.
type VLANSet = switching.VLANSet

// NewVLANSet copies and deduplicates the supplied VLAN candidates.
func NewVLANSet(ids ...VLANIndex) VLANSet { return switching.NewVLANSet(ids...) }

// VLANs lists VLANs in the active bridge context.
func (s Switching) VLANs(ctx context.Context) (Sample[[]VLAN], error) { return s.d.engine.VLANs(ctx) }

// PortPVID records ingress VLAN evidence and the original object instance.
type PortPVID = driver.PortPVID

// PVID reads one interface's ingress VLAN independently of egress membership.
// A value inferred from Extreme's unique untagged VLAN is marked Inferred.
func (s Switching) PVID(ctx context.Context, id IfIndex) (Sample[PortPVID], error) {
	return s.d.engine.PVID(ctx, id)
}

// Memberships returns per-port tagging information.
func (s Switching) Memberships(ctx context.Context) (Sample[[]Membership], error) {
	return s.d.engine.Memberships(ctx)
}

// Forwarding keeps all VLAN candidates and the source index of each MAC.
func (s Switching) Forwarding(ctx context.Context) (Sample[[]ForwardingEntry], error) {
	return s.d.engine.Forwarding(ctx)
}

// LookupMAC returns every matching observation. An empty complete result is valid.
func (s Switching) LookupMAC(ctx context.Context, mac net.HardwareAddr) (Sample[[]ForwardingEntry], error) {
	if len(mac) != 6 {
		return Sample[[]ForwardingEntry]{}, ErrMalformed
	}
	key := [6]byte(mac)
	fdb, err := s.Forwarding(ctx)
	return selectRows(fdb, func(v ForwardingEntry) bool { return v.Key.MAC == key }), err
}

// Database selects all forwarding entries from a particular filtering database.
func (s Switching) Database(ctx context.Context, id FDBID) (Sample[[]ForwardingEntry], error) {
	fdb, err := s.Forwarding(ctx)
	return selectRows(fdb, func(v ForwardingEntry) bool { return v.Key.ID.State == Present && v.Key.ID.Value == id }), err
}

// LinkGroups resolves aggregate membership.
func (s Switching) LinkGroups(ctx context.Context) (Sample[[]LinkGroup], error) {
	return s.d.engine.LinkGroups(ctx)
}

// SpanningTrees returns per-tree port state.
func (s Switching) SpanningTrees(ctx context.Context) (Sample[[]TreePort], error) {
	return s.d.engine.SpanningTrees(ctx)
}

// BPDUMode records an explicit override or switch-wide default.
type BPDUMode = switching.BPDUMode

// Per-port BPDU guard and filter modes.
const (
	BPDUEnable  = switching.BPDUEnable
	BPDUDisable = switching.BPDUDisable
	BPDUDefault = switching.BPDUDefault
)

// BPDUPolicy separates the configured mode and the resolved policy.
type BPDUPolicy = switching.BPDUPolicy

// Protection reports a bridge port's spanning-tree protection policies.
type Protection = switching.Protection

// Protection reads per-port BPDU guard, BPDU filter, root guard and loop guard.
func (s Switching) Protection(ctx context.Context) (Sample[[]Protection], error) {
	return s.d.engine.Protection(ctx)
}

// MSTRegion preserves the name, revision and digest in a bridge component.
type MSTRegion = switching.MSTRegion

// MSTAssignment associates a VLAN with one spanning tree within its component.
type MSTAssignment = switching.MSTAssignment

// MSTRegions reads the multiple spanning tree region configuration.
func (s Switching) MSTRegions(ctx context.Context) (Sample[[]MSTRegion], error) {
	return s.d.engine.MSTRegions(ctx)
}

// MSTAssignments reads VLAN-to-instance assignments, retaining instance zero.
func (s Switching) MSTAssignments(ctx context.Context) (Sample[[]MSTAssignment], error) {
	return s.d.engine.MSTAssignments(ctx)
}

// AccessVLAN separates a port's ingress PVID from target VLAN egress and
// untagged membership in the Q-BRIDGE static configuration.
type AccessVLAN = driver.AccessVLAN

// AccessVLAN reads one interface mapping and its configured membership.
// Absent or unknown fields cannot establish an access VLAN.
func (s Switching) AccessVLAN(ctx context.Context, id IfIndex, vid VLANID) (Sample[AccessVLAN], error) {
	return s.d.engine.AccessVLAN(ctx, id, vid)
}
