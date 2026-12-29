package driver

import (
	"context"

	"github.com/gatework/snmp/internal/switching"
)

const (
	ieeePortInterface  Symbol = "IEEE8021-BRIDGE-MIB::ieee8021BridgeBasePortIfIndex"
	ieeeDatabase       Symbol = "IEEE8021-Q-BRIDGE-MIB::ieee8021QBridgeVlanFdbId"
	ieeeVLANName       Symbol = "IEEE8021-Q-BRIDGE-MIB::ieee8021QBridgeVlanStaticName"
	ieeeVLANStatus     Symbol = "IEEE8021-Q-BRIDGE-MIB::ieee8021QBridgeVlanStatus"
	ieeeEgress         Symbol = "IEEE8021-Q-BRIDGE-MIB::ieee8021QBridgeVlanCurrentEgressPorts"
	ieeeUntagged       Symbol = "IEEE8021-Q-BRIDGE-MIB::ieee8021QBridgeVlanCurrentUntaggedPorts"
	ieeeStaticEgress   Symbol = "IEEE8021-Q-BRIDGE-MIB::ieee8021QBridgeVlanStaticEgressPorts"
	ieeeStaticUntagged Symbol = "IEEE8021-Q-BRIDGE-MIB::ieee8021QBridgeVlanStaticUntaggedPorts"
	ieeePVID           Symbol = "IEEE8021-Q-BRIDGE-MIB::ieee8021QBridgePvid"
	ieeeTreeState      Symbol = "IEEE8021-SPANNING-TREE-MIB::ieee8021SpanningTreePortState"
	ieeeTreeRoot       Symbol = "IEEE8021-SPANNING-TREE-MIB::ieee8021SpanningTreeDesignatedRoot"
	ieeeTreeBridge     Symbol = "IEEE8021-SPANNING-TREE-MIB::ieee8021SpanningTreePortDesignatedBridge"
	ieeeTreePort       Symbol = "IEEE8021-SPANNING-TREE-MIB::ieee8021SpanningTreePortDesignatedPort"
	ieeeTreeRole       Symbol = "IEEE8021-MSTP-MIB::ieee8021MstpCistPortRole"
)

func componentKey(component, index uint32) Index {
	return numberKey(component) + "." + numberKey(index)
}

func (t *projection) ieeeVLANs(ctx context.Context) (Sample[[]VLAN], error) {
	t.load(ctx, ieeeVLANName, ieeeVLANStatus)
	var rows []VLAN
	for _, k := range t.keys() {
		key, ok := t.membershipKey(k)
		if !ok {
			continue
		}
		rows = append(rows, VLAN{
			Index: key.VLAN, TimeMark: key.TimeMark, Component: key.Component,
			Name:   t.text(ieeeVLANName, componentKey(key.Component.Value, uint32(key.VLAN))),
			Status: t.number(ieeeVLANStatus, k), DatabaseID: t.databaseID(ieeeDatabase, k), Source: t.primary,
		})
	}
	return finishProjection(t, rows)
}

func (t *projection) componentInterface(component, port uint32) Field[IfIndex] {
	k := componentKey(component, port)
	raw := t.number(ieeePortInterface, k)
	if raw.State == Present {
		switch {
		case raw.Value == 0:
			raw.State = Absent
		case !portNumber(raw.Value):
			raw.State = Invalid
			t.invalid(ieeePortInterface, k)
		}
	}
	return Field[IfIndex]{State: raw.State, Value: IfIndex(raw.Value)}
}

// The common tree uses component+port. An MSTI adds an instance between
// those arcs. Joining on the port number alone would cross components.
func (t *projection) commonTreePorts() []TreePort {
	var rows []TreePort
	for _, k := range SortedIndices(t.columns[ieeeTreeState].Data) {
		p, err := indexParts(k, 2)
		if err != nil || p[0] == 0 || p[1] == 0 {
			t.invalid(ieeeTreeState, k)
			continue
		}
		rows = append(rows, TreePort{
			Key: k, Source: ieeeTreeState, Component: p[0], Port: BridgePort(p[1]), Interface: t.componentInterface(p[0], p[1]),
			State: t.number(ieeeTreeState, k), Role: t.number(ieeeTreeRole, k),
			Root:             cell(t, ieeeTreeRoot, numberKey(p[0]), switching.DecodeBridgeID),
			DesignatedBridge: cell(t, ieeeTreeBridge, k, switching.DecodeBridgeID),
			DesignatedPort:   cell(t, ieeeTreePort, k, switching.DecodePortID),
		})
	}
	return rows
}
