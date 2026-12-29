package driver

import (
	"context"

	"github.com/gatework/snmp/internal/switching"
)

const (
	rstpEdge Symbol = "RSTP-MIB::dot1dStpPortOperEdgePort"
	cistEdge Symbol = "IEEE8021-MSTP-MIB::ieee8021MstpCistPortOperEdgePort"
)

// EdgePorts selects the active CIST representation before falling back to RSTP.
func (c *Client) EdgePorts(ctx context.Context) (Sample[[]switching.EdgePort], error) {
	ctx = c.operation(ctx)
	t := project(ctx, c.reader, cistEdge, rstpEdge)
	count := 1
	if t.primary == cistEdge {
		count = 2
		t.load(ctx, ieeePortInterface)
	} else {
		t.load(ctx, dot1dBasePortIfIndex)
	}
	var rows []switching.EdgePort
	for _, k := range t.keys() {
		arcs, err := indexParts(k, count)
		if err != nil || arcs[0] == 0 || arcs[count-1] == 0 {
			t.invalid(t.primary, k)
			continue
		}
		row := switching.EdgePort{Source: t.primary, Key: k, Port: BridgePort(arcs[count-1]), Operational: cell(t, t.primary, k, securityTruth)}
		if count == 2 {
			row.Component = Field[uint32]{Value: arcs[0], State: Present}
			row.Interface = t.componentInterface(arcs[0], arcs[1])
		} else {
			row.Component.State = Absent
			row.Interface = t.bridgeInterface(k)
		}
		rows = append(rows, row)
	}
	return finishProjection(t, rows)
}
