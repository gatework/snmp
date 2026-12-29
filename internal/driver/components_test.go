package driver

import (
	"errors"
	"testing"
	"time"

	"github.com/gatework/snmp/internal/inventory"
	"github.com/gatework/snmp/internal/schema"
)

func hardwareReplayClient(t *testing.T, id string, coverage map[Symbol]Completion, rows ...capRecord) *Client {
	t.Helper()
	root := func(sym Symbol) OID {
		t.Helper()
		o, err := (schema.Catalog{}).Resolve(sym)
		if err != nil {
			t.Fatal(sym, err)
		}
		return o
	}
	scopes := make(map[OID]Completion)
	for _, sym := range []Symbol{
		f5Serial, f5Model, f5DiskName, f5DiskModel, f5DiskVendor, f5DiskSize, f5DiskType, f5DiskVersion, f5DiskSerial,
		f5PSUName, f5PSUPart, f5PSUSerial,
	} {
		scopes[root(sym)] = Complete
	}
	for _, table := range []moduleColumns{foundryStack, foundrySingle} {
		for _, sym := range []Symbol{table.description, table.kind, table.status, table.serial, table.ports} {
			scopes[root(sym)] = Complete
		}
	}
	for s, state := range coverage {
		if state == Unverified {
			delete(scopes, root(s))
		} else {
			scopes[root(s)] = state
		}
	}
	var bindings []VarBind
	for _, r := range rows {
		bindings = append(bindings, VarBind{OID: root(r.symbol) + "." + OID(r.index), Value: r.value})
	}
	c := observedClient(t, bindings, scopes)
	c.profile.Store(&Profile{Driver: id})
	return c
}

func TestComponentsF5OS(t *testing.T) {
	const (
		platform Index = "8.112.108.97.116.102.111.114.109"
		cpu      Index = "3.99.112.117"
		disk     Index = platform + ".1.65"
		psu      Index = platform + ".1.66"
	)
	c := hardwareReplayClient(t, "layer3.f5os", nil,
		capRecord{f5Serial, platform, capText("S1")}, capRecord{f5Model, platform, capText("r1000")},
		capRecord{f5Serial, cpu, capText("C1")}, capRecord{f5Model, cpu, capText("CPU")},
		capRecord{f5DiskName, disk, capText("A")}, capRecord{f5DiskSerial, disk, capText("SSD1")},
		capRecord{f5DiskModel, disk, capText("NVME")}, capRecord{f5DiskType, disk, capText("SSD")},
		capRecord{f5DiskVersion, disk, capText("v1")}, capRecord{f5DiskVendor, disk, capText("V")},
		capRecord{f5DiskSize, disk, capText("2TB")}, capRecord{f5PSUName, psu, capText("B")},
		capRecord{f5PSUPart, psu, capText("P1")}, capRecord{f5PSUSerial, psu, capText("PS1")})
	got, err := c.Components(t.Context())
	if err != nil || len(got.Data) != 4 || got.Completion != Complete || !got.ObservedAt.Equal(time.Unix(123, 0)) {
		t.Fatalf("%+v %v", got, err)
	}
	processor, chassis, supply, drive := got.Data[0], got.Data[1], got.Data[2], got.Data[3]
	if processor.Source != f5Serial || processor.Index != cpu || processor.Name.Value != "cpu" ||
		processor.Kind != inventory.ComponentModule || processor.Serial.Value != "C1" ||
		chassis.Name.Value != "platform" || chassis.Kind != inventory.ComponentChassis || chassis.Model.Value != "r1000" {
		t.Fatal(processor, chassis)
	}
	if supply.Source != f5PSUName || supply.Index != psu || supply.Platform.Value != "platform" || supply.PartNumber.Value != "P1" ||
		supply.Name.Value != "B" || supply.Serial.Value != "PS1" || supply.Model.State != Unknown ||
		supply.Kind != inventory.ComponentPowerSupply {
		t.Fatal(supply)
	}
	if drive.Source != f5DiskName || drive.Index != disk || drive.Name.Value != "A" || drive.Platform.Value != "platform" ||
		drive.Kind != inventory.ComponentDisk || drive.Model.Value != "NVME" || drive.Serial.Value != "SSD1" ||
		drive.DiskType.Value != "SSD" || drive.DiskSize.Value != "2TB" || drive.Revision.Value != "v1" ||
		drive.Manufacturer.Value != "V" {
		t.Fatal(drive)
	}
}

func TestComponentsF5MissingAndMalformed(t *testing.T) {
	c := hardwareReplayClient(t, "layer3.f5os", map[Symbol]Completion{f5PSUName: Unsupported, f5Serial: Unsupported},
		capRecord{f5Model, "3.99.112.117", capText("CPU")},
		capRecord{f5DiskName, "1.97.1.65", capText("B")})
	got, err := c.Components(t.Context())
	if !errors.Is(err, ErrMalformed) || !errors.Is(err, ErrIncomplete) || got.Completion != Partial ||
		len(got.Data) != 1 || got.Data[0].Source != f5Model || got.Data[0].Serial.State != Unknown {
		t.Fatalf("%+v %v", got, err)
	}
	c = hardwareReplayClient(t, "layer3.f5os", nil, capRecord{f5Serial, "3.99.112", capText("C1")})
	if got, err = c.Components(t.Context()); !errors.Is(err, ErrMalformed) || len(got.Data) > 0 || got.Completion != Partial {
		t.Fatal(got, err)
	}
}

func TestComponentRejectsNormalizedIndexMatch(t *testing.T) {
	// Both names normalize to a space. A tab in the wire index is still a different component.
	c := hardwareReplayClient(t, "layer3.f5os", nil, capRecord{f5DiskName, "1.97.1.9", capText(" ")})
	got, err := c.Components(t.Context())
	if !errors.Is(err, ErrMalformed) || got.Completion != Partial || len(got.Data) != 0 {
		t.Fatal(got, err)
	}
}

func TestComponentsFoundry(t *testing.T) {
	s := foundryStack
	c := hardwareReplayClient(t, "layer3.foundry", nil,
		capRecord{s.description, "2.1", capText("Chassis")}, capRecord{s.serial, "2.1", capText("SN1")},
		capRecord{s.kind, "2.1", capUint(144)}, capRecord{s.status, "2.1", capText("online")},
		capRecord{s.ports, "2.1", capUint(24)}, capRecord{s.description, "2.11", capText("Card")},
		capRecord{s.serial, "2.11", capText("")}, capRecord{s.status, "2.11", capText("")},
		capRecord{s.kind, "2.11", capUint(100000)}, capRecord{foundrySingle.serial, "2", capText("unrelated")})
	got, err := c.Components(t.Context())
	if err != nil || len(got.Data) != 2 || got.Completion != Complete {
		t.Fatalf("%+v %v", got, err)
	}
	a, b := got.Data[0], got.Data[1]
	if a.Index != "2.1" || a.Source != s.description || a.Description.Value != "Chassis" || a.Serial.Value != "SN1" ||
		a.ModuleType.Value != 144 || a.ModuleTypeName.Value != "fgs24PortManagementModule" || !a.Inserted.Value ||
		a.Unit.Value != 2 || a.Slot.Value != 1 || a.PortCount.Value != 24 {
		t.Fatal(a)
	}
	if b.Index != "2.11" || b.Kind != inventory.ComponentModule || b.ModuleType.Value != 100000 ||
		b.Serial.State != Absent || b.ModuleTypeName.State != Unknown || b.Inserted.State != Present || b.Inserted.Value {
		t.Fatal(b)
	}
}

func TestComponentsFoundryFallback(t *testing.T) {
	for _, state := range []Completion{Complete, Unsupported, Partial, Unverified} {
		c := hardwareReplayClient(t, "layer3.foundry", map[Symbol]Completion{
			foundryStack.description: state, foundrySingle.serial: Unsupported,
		}, capRecord{foundrySingle.description, "7", capText("Chassis")})
		got, err := c.Components(t.Context())
		if state == Unverified || state == Partial {
			if !errors.Is(err, ErrIncomplete) || len(got.Data) > 0 || got.Completion != state {
				t.Fatalf("%v: %+v %v", state, got, err)
			}
			continue
		}
		if err != nil || got.Completion != Complete || len(got.Data) != 1 || got.Data[0].Index != "7" ||
			got.Data[0].Source != foundrySingle.description || got.Data[0].Serial.State != Unknown ||
			got.Data[0].Status.State != Absent || got.Data[0].Slot.State != Unknown {
			t.Fatalf("%v: %+v %v", state, got, err)
		}
	}
}

func TestComponentsCoverage(t *testing.T) {
	c := hardwareReplayClient(t, "layer3.foundry", map[Symbol]Completion{foundryStack.serial: Unverified},
		capRecord{foundryStack.description, "3.1", capText("Module")})
	got, err := c.Components(t.Context())
	if !errors.Is(err, ErrOfflineMiss) || got.Completion != Partial || len(got.Data) != 1 ||
		got.Data[0].Serial.State != Unknown || got.Data[0].PortCount.State != Absent {
		t.Fatalf("%+v %v", got, err)
	}
	c = hardwareReplayClient(t, "layer3.f5os", map[Symbol]Completion{
		f5Serial: Unsupported, f5Model: Unsupported, f5PSUName: Unsupported, f5DiskName: Unsupported,
	})
	got, err = c.Components(t.Context())
	if !errors.Is(err, ErrUnsupported) || got.Completion != Unsupported || len(got.Data) > 0 {
		t.Fatal(got, err)
	}
	c = observedClient(t, nil, nil)
	got, err = c.Components(t.Context())
	if !errors.Is(err, ErrUnsupported) || got.Completion != Unsupported || len(got.Data) > 0 {
		t.Fatal(got, err)
	}
}
