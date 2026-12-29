package driver

import (
	"context"

	"github.com/gatework/snmp/internal/switching"
)

// LinkGroup is one aggregation interface with its member interfaces.
type LinkGroup = switching.LinkGroup

// LinkGroups resolves local members without reading peer and actor tables.
func (c *Client) LinkGroups(ctx context.Context) (Sample[[]LinkGroup], error) {
	ctx = c.Observation(ctx)
	if err := c.CheckOpen(ctx); err != nil {
		return Sample[[]LinkGroup]{}, err
	}
	r := c.lagReader(ctx)
	rows := r.members(ctx)
	state, err := r.result()
	return Sample[[]LinkGroup]{Data: rows, ObservedAt: r.observed, Completion: state}, err
}

// BridgeID contains the priority and MAC portions of an STP bridge ID.
type BridgeID = switching.BridgeID

// TreePort is one spanning-tree port in a particular component and instance.
// An MST port number is meaningful only inside its component.
type TreePort = switching.TreePort

// SpanningTrees prefers per-instance MST state and falls back to the
// current BRIDGE-MIB tree when no MST rows are advertised.
func (c *Client) SpanningTrees(ctx context.Context) (Sample[[]TreePort], error) {
	ctx = c.operation(ctx)
	t := project(ctx, c.reader, ieee8021MstpPortState, ieeeTreeState, dot1dStpPortState)
	if t.primary == ieee8021MstpPortState || t.primary == ieeeTreeState {
		return t.multipleTrees(ctx)
	}
	t.load(ctx, dot1dBasePortIfIndex, dot1dStpPortPathCost, dot1dStpPortDesignatedBridge, dot1dStpPortDesignatedRoot, dot1dStpPortDesignatedPort)
	var rows []TreePort
	for _, k := range t.keys() {
		p, err := indexParts(k, 1)
		if err != nil || p[0] == 0 || p[0] > 65535 {
			t.invalid(t.primary, k)
			continue
		}
		rows = append(rows, TreePort{
			Key: k, Source: t.primary, Port: BridgePort(p[0]), Interface: t.bridgeInterface(k),
			State: t.number(t.primary, k), PathCost: t.number(dot1dStpPortPathCost, k),
			Root:             cell(t, dot1dStpPortDesignatedRoot, k, switching.DecodeBridgeID),
			DesignatedBridge: cell(t, dot1dStpPortDesignatedBridge, k, switching.DecodeBridgeID),
			DesignatedPort:   cell(t, dot1dStpPortDesignatedPort, k, switching.DecodePortID),
		})
	}
	return finishProjection(t, rows)
}

func (t *projection) multipleTrees(ctx context.Context) (Sample[[]TreePort], error) {
	t.load(ctx, ieeeTreeState, ieeePortInterface)
	if len(t.columns[ieeeTreeState].Data) > 0 {
		t.load(ctx, ieeeTreeRole, ieeeTreeBridge, ieeeTreeRoot, ieeeTreePort)
	}
	rows := t.commonTreePorts()
	if t.primary == ieeeTreeState {
		return finishProjection(t, rows)
	}
	t.load(ctx, ieee8021MstpPortRole, ieee8021MstpPortDesignatedBridge, ieee8021MstpDesignatedRoot)
	for _, k := range t.keys() {
		p, err := indexParts(k, 3)
		if err != nil || p[0] == 0 || p[1] > 4094 || p[2] == 0 {
			t.invalid(t.primary, k)
			continue
		}
		tree := numberKey(p[0]) + "." + numberKey(p[1])
		rows = append(rows, TreePort{
			Key: k, Source: t.primary, Component: p[0], Instance: p[1], Port: BridgePort(p[2]), Interface: t.componentInterface(p[0], p[2]),
			State: t.number(t.primary, k), Role: t.number(ieee8021MstpPortRole, k),
			Root:             cell(t, ieee8021MstpDesignatedRoot, tree, switching.DecodeBridgeID),
			DesignatedBridge: cell(t, ieee8021MstpPortDesignatedBridge, k, switching.DecodeBridgeID),
		})
	}
	return finishProjection(t, rows)
}
