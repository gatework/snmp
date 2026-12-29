package driver

import (
	"bytes"
	"context"

	"github.com/gatework/snmp/internal/inventory"
)

const (
	f5Serial      Symbol = "F5-PLATFORM-STATS-MIB::serialNo"
	f5Model       Symbol = "F5-PLATFORM-STATS-MIB::model"
	f5PSUName     Symbol = "F5-PLATFORM-STATS-MIB::psuName"
	f5PSUSerial   Symbol = "F5-PLATFORM-STATS-MIB::psuSerialNo"
	f5PSUPart     Symbol = "F5-PLATFORM-STATS-MIB::psuPartNo"
	f5DiskName    Symbol = "F5-PLATFORM-STATS-MIB::diskName"
	f5DiskSerial  Symbol = "F5-PLATFORM-STATS-MIB::diskSerialNo"
	f5DiskModel   Symbol = "F5-PLATFORM-STATS-MIB::diskModel"
	f5DiskVendor  Symbol = "F5-PLATFORM-STATS-MIB::diskVendor"
	f5DiskSize    Symbol = "F5-PLATFORM-STATS-MIB::diskSize"
	f5DiskType    Symbol = "F5-PLATFORM-STATS-MIB::diskType"
	f5DiskVersion Symbol = "F5-PLATFORM-STATS-MIB::diskVersion"
)

func (t *projection) f5Components(ctx context.Context) []inventory.Component {
	t.componentColumns(ctx, f5Serial, f5Model)
	// The component name is the INDEX. A module with no recorded serial
	// still has an identity when its model column contains that instance.
	sources := make(map[Index]Symbol)
	for k := range t.columns[f5Model].Data {
		sources[k] = f5Model
	}
	for k := range t.columns[f5Serial].Data {
		sources[k] = f5Serial
	}
	var rows []inventory.Component
	for _, k := range SortedIndices(sources) {
		src := sources[k]
		parts, err := t.directory().DecodeIndex(src, k)
		if err != nil || len(parts) != 1 {
			t.invalid(src, k)
			continue
		}
		name, err := Text(parts[0].Value)
		if err != nil || name == "" {
			t.invalid(src, k)
			continue
		}
		rows = append(rows, inventory.Component{
			Source: src, Index: k, Kind: inventory.PlatformKind(name),
			Name: Field[string]{State: Present, Value: name}, Model: t.text(f5Model, k), Serial: t.text(f5Serial, k),
		})
	}
	for _, src := range []Symbol{f5PSUName, f5DiskName} {
		t.componentColumns(ctx, src)
		if len(t.columns[src].Data) == 0 {
			continue
		}
		if src == f5PSUName {
			t.componentColumns(ctx, f5PSUSerial, f5PSUPart)
		} else {
			t.componentColumns(ctx, f5DiskSerial, f5DiskModel, f5DiskVendor, f5DiskSize, f5DiskType, f5DiskVersion)
		}
		for _, k := range SortedIndices(t.columns[src].Data) {
			if row, ok := t.f5Part(src, k); ok {
				rows = append(rows, row)
			}
		}
	}
	return rows
}

// The two name components are separately length-prefixed. Keep both and
// reject mismatched index objects instead of associating a different disk.
func (t *projection) f5Part(src Symbol, k Index) (inventory.Component, bool) {
	parts, err := t.directory().DecodeIndex(src, k)
	if err != nil || len(parts) != 2 {
		t.invalid(src, k)
		return inventory.Component{}, false
	}
	platform, platformErr := Text(parts[0].Value)
	raw := t.raw(src, k)
	name, nameErr := Text(raw.Value)
	if platformErr != nil || platform == "" || nameErr != nil || name == "" || raw.State != Present || !bytes.Equal(parts[1].Value.Bytes, raw.Value.Bytes) {
		t.invalid(src, k)
		return inventory.Component{}, false
	}
	row := inventory.Component{
		Source: src, Index: k, Name: Field[string]{State: Present, Value: name}, Platform: Field[string]{State: Present, Value: platform},
	}
	if src == f5PSUName {
		row.Kind = inventory.ComponentPowerSupply
		row.PartNumber = t.text(f5PSUPart, k)
		row.Serial = t.text(f5PSUSerial, k)
	} else {
		row.Kind = inventory.ComponentDisk
		row.Model = t.text(f5DiskModel, k)
		row.Serial = t.text(f5DiskSerial, k)
		row.Manufacturer = t.text(f5DiskVendor, k)
		row.Revision = t.text(f5DiskVersion, k)
		row.DiskType = t.text(f5DiskType, k)
		row.DiskSize = t.text(f5DiskSize, k)
	}
	return row, true
}
