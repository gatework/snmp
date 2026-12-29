package driver

import (
	"context"

	"github.com/gatework/snmp/internal/inventory"
)

type moduleColumns struct {
	description, serial, kind, status, ports Symbol
}

var foundryStack = moduleColumns{
	description: "FOUNDRY-SN-AGENT-MIB::snAgentConfigModule2Description",
	serial:      "FOUNDRY-SN-AGENT-MIB::snAgentConfigModule2SerialNumber",
	kind:        "FOUNDRY-SN-AGENT-MIB::snAgentConfigModule2Type",
	status:      "FOUNDRY-SN-AGENT-MIB::snAgentConfigModule2OperStatus",
	ports:       "FOUNDRY-SN-AGENT-MIB::snAgentConfigModule2NumberOfPorts",
}

var foundrySingle = moduleColumns{
	description: "FOUNDRY-SN-AGENT-MIB::snAgentConfigModuleDescription",
	serial:      "FOUNDRY-SN-AGENT-MIB::snAgentConfigModuleSerialNumber",
	kind:        "FOUNDRY-SN-AGENT-MIB::snAgentConfigModuleType",
	status:      "FOUNDRY-SN-AGENT-MIB::snAgentConfigModuleOperStatus",
	ports:       "FOUNDRY-SN-AGENT-MIB::snAgentConfigModuleNumberOfPorts",
}

// Foundry uses unrelated INDEX definitions for chassis and stack tables.
// Switching families per field would misattribute serial numbers to slots.
func (t *projection) foundryComponents(ctx context.Context) []inventory.Component {
	table := foundryStack
	t.componentColumns(ctx, table.description)
	first := t.columns[table.description]
	if len(first.Data) == 0 && len(t.issues) == 0 && (first.Completion == Unsupported || first.Completion == Complete) {
		table = foundrySingle
		t.componentColumns(ctx, table.description)
	}
	if len(t.columns[table.description].Data) == 0 {
		return nil
	}
	t.componentColumns(ctx, table.serial, table.kind, table.status, table.ports)
	labels := t.enumLabels(table.kind)
	var rows []inventory.Component
	for _, k := range SortedIndices(t.columns[table.description].Data) {
		row := inventory.Component{
			Source: table.description, Index: k, Kind: inventory.ComponentModule,
			Description: t.text(table.description, k), Serial: t.text(table.serial, k),
			ModuleType: t.number(table.kind, k), PortCount: t.number(table.ports, k), Status: t.text(table.status, k),
		}
		row.ModuleTypeName.State = row.ModuleType.State
		if row.ModuleType.State == Present {
			row.ModuleTypeName.Value = labels[row.ModuleType.Value]
			if row.ModuleTypeName.Value == "" {
				row.ModuleTypeName.State = Unknown
			}
		}
		if table == foundryStack {
			parts, err := indexParts(k, 2)
			if err != nil {
				t.invalid(table.description, k)
				continue
			}
			row.Unit = Field[uint32]{State: Present, Value: parts[0]}
			row.Slot = Field[uint32]{State: Present, Value: parts[1]}
		}
		inventory.FoundryPresence(&row)
		rows = append(rows, row)
	}
	return rows
}
