package snmp

import (
	"context"
	"slices"

	"github.com/gatework/snmp/internal/routing"
)

// Routing reads the current management context's layer-three tables.
type Routing struct{ d *Device }

// Addresses returns interface IPv4 and IPv6 addresses.
func (r Routing) Addresses(ctx context.Context) (Sample[[]IPAddress], error) {
	return r.d.engine.Addresses(ctx)
}

// Bindings returns ARP and ND observations before per-instance filtering.
func (r Routing) Bindings(ctx context.Context) (Sample[[]NeighborBinding], error) {
	return r.d.engine.Bindings(ctx)
}

// Routes retains distinct paths for the same network.
func (r Routing) Routes(ctx context.Context) (Sample[[]Route], error) { return r.d.engine.Routes(ctx) }

// Instances lists advertised VRFs in this management scope.
func (r Routing) Instances(ctx context.Context) (Sample[[]Instance], error) {
	return r.d.engine.Instances(ctx)
}

// VRFKey identifies an instance within both the authorized logical scope and
// the protocol context (v3 ContextName or the non-secret v1/v2c ContextID).
type VRFKey struct {
	Scope           Scope
	ProtocolContext string
	Name            string
}

// VRF selects a routing instance within this device view.
type VRF struct {
	d        *Device
	key      VRFKey
	excluded map[string][]IfIndex
}

// VRF selects an instance without any implicit credential changes.
func (r Routing) VRF(name string) VRF {
	if name == "" {
		name = "default"
	}
	return VRF{d: r.d, key: VRFKey{Scope: r.d.Scope(), ProtocolContext: r.d.ProtocolContext(), Name: name}}
}

// Key returns the routing and management context identity.
func (v VRF) Key() VRFKey { return v.key }

// VRFSubnet represents a connected or interface subnet. Interfaces retains
// all in-scope candidates. Check Interface.State before using a single port.
type VRFSubnet = routing.VRFSubnet

// WithExclusions returns a copy with observed non-default VRF memberships.
// It snapshots the supplied slices. Unknown instances or conflicting ownership
// fail the query instead of attributing addresses to the default instance.
func (v VRF) WithExclusions(ports map[string][]IfIndex) VRF {
	v.excluded = make(map[string][]IfIndex, len(ports))
	for name, ids := range ports {
		v.excluded[name] = slices.Clone(ids)
	}
	return v
}

// VRFQuery supplies optional names when the agent cannot enumerate instances.
type VRFQuery struct{ FallbackNames []string }

// VRFList records whether the same observation established complete ownership.
type VRFList struct {
	Instances     []Instance
	Authoritative Field[bool]
}

// VRFs observes the list, membership and authority using one operation.
func (r Routing) VRFs(ctx context.Context, query VRFQuery) (Sample[VRFList], error) {
	rows, authority, err := r.d.engine.VRFSnapshot(ctx, query.FallbackNames)
	return Sample[VRFList]{Data: VRFList{Instances: rows.Data, Authoritative: authority}, Completion: rows.Completion, ObservedAt: rows.ObservedAt}, err
}

// InContext performs a read through the explicitly authorized provider for this VRF.
func (v VRF) InContext(ctx context.Context, use func(*Device) error) error {
	s := Scope{Kind: VRFScope, Name: v.key.Name}
	return v.d.InScope(ctx, s, use)
}

// Interfaces resolves port ownership for this management context.
func (r Routing) Interfaces(ctx context.Context) (Sample[map[IfIndex]string], error) {
	return r.d.engine.VRFInterfaces(ctx)
}

// Addresses returns only addresses attributed to this VRF.
func (v VRF) Addresses(ctx context.Context) (Sample[[]IPAddress], error) {
	return v.d.engine.VRFAddresses(ctx, v.key.Name, v.excluded)
}

// Neighbors excludes self addresses and records belonging to other VRFs.
func (v VRF) Neighbors(ctx context.Context) (Sample[[]NeighborBinding], error) {
	return v.d.engine.VRFNeighbors(ctx, v.key.Name, v.excluded)
}

// Subnets merges connected routes and interface addresses within this instance.
func (v VRF) Subnets(ctx context.Context) (Sample[[]VRFSubnet], error) {
	return v.d.engine.VRFSubnets(ctx, v.key.Name, v.excluded)
}
