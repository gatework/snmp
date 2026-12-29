package driver

import (
	"errors"
	"math"
	"testing"
)

func powerClient(t *testing.T, id string, coverage map[Symbol]Completion, records ...capRecord) *Client {
	t.Helper()
	c := capClient(t, "", coverage, records...)
	c.profile.Store(&Profile{Driver: id})
	return c
}

func TestPowerTPLink(t *testing.T) {
	c := powerClient(t, "layer2.tplink", nil,
		capRecord{tpStatus, "2", capUint(2)}, capRecord{tpAdmin, "2", capUint(1)},
		capRecord{tpClass, "2", capUint(4)}, capRecord{tpPower, "2", capUint(127)}, capRecord{tpLimit, "2", capUint(300)},
		capRecord{tpStatus, "3", capUint(0)}, capRecord{tpAdmin, "3", capUint(0)},
		capRecord{tpClass, "3", capUint(7)}, capRecord{tpPower, "3", capUint(0)},
		capRecord{ifDescr, "43", capText("Gi1/0/2")}, capRecord{ifDescr, "44", capText("Gi2/0/3")},
		capRecord{tpCapacity, "", capUint(1700)}, capRecord{tpConsumption, "", capUint(567)})
	got, err := c.Power(t.Context())
	if err != nil || got.Completion != Complete || len(got.Data) != 2 {
		t.Fatalf("power %+v: %v", got, err)
	}
	on, off := got.Data[0], got.Data[1]
	if on.Key != "2" || on.Source != tpStatus || on.Interface.Value != 43 || on.Detection.Value != 3 || on.VendorStatus.Value != "on" ||
		on.Admin.Value != 1 || on.Class.Value != 4 || on.Milliwatts.Value != 12700 || on.ConfiguredLimitMilliwatts.Value != 30000 ||
		on.ClassLimitMilliwatts.Value != 25500 || on.NegotiatedMilliwatts.State != Unknown {
		t.Fatalf("on %+v", on)
	}
	if off.Interface.State != Unknown || off.Detection.Value != 1 || off.Admin.Value != 2 || off.Class.State != Unknown ||
		off.Milliwatts.State != Present || off.Milliwatts.Value != 0 {
		t.Fatalf("off %+v", off)
	}
	supply, err := c.PowerBudgets(t.Context())
	if err != nil || len(supply.Data) != 1 || supply.Data[0].Key != "0" || supply.Data[0].CapacityMilliwatts.Value != 170000 ||
		supply.Data[0].ConsumedMilliwatts.Value != 56700 {
		t.Fatalf("supply %+v: %v", supply, err)
	}
}

func TestPowerConflictingInterfacesAndOverflow(t *testing.T) {
	c := powerClient(t, "layer2.tplink", nil,
		capRecord{tpStatus, "2", capUint(2)}, capRecord{tpPower, "2", capUint(math.MaxUint32/100 + 1)},
		capRecord{ifDescr, "10", capText("Gi1/0/2")}, capRecord{ifDescr, "20", capText("Gi1/0/2")})
	got, err := c.Power(t.Context())
	if !errors.Is(err, ErrMalformed) || got.Completion != Partial || len(got.Data) != 1 ||
		got.Data[0].Interface.State != Invalid || got.Data[0].Milliwatts.State != Invalid {
		t.Fatalf("%+v: %v", got, err)
	}
}

func TestPowerJuniperRequiresCompletePhysicalJoin(t *testing.T) {
	for _, coverage := range []Completion{Complete, Partial} {
		c := powerClient(t, "layer3.juniper", map[Symbol]Completion{ifDescr: coverage},
			capRecord{pethPsePortDetectionStatus, "2.4", capUint(3)},
			capRecord{ifDescr, "43", capText("ge-1/0/3")}, capRecord{ifDescr, "44", capText("ge-1/0/3.0")},
			capRecord{ifDescr, "45", capText("ge-1/1/3")})
		got, err := c.Power(t.Context())
		if len(got.Data) != 1 || got.Completion != coverage {
			t.Fatalf("%+v: %v", got, err)
		}
		row := got.Data[0]
		if coverage == Complete && (err != nil || row.Interface.Value != 43 || row.Group != 2 || row.Port != 4) {
			t.Fatalf("%+v: %v", row, err)
		}
		if coverage == Partial && (!errors.Is(err, ErrIncomplete) || row.Interface.State != Unknown) {
			t.Fatalf("%+v: %v", row, err)
		}
	}
}

func TestPowerAruba(t *testing.T) {
	c := powerClient(t, "layer3.aruba", nil,
		capRecord{arubaPowerState, "13", capUint(1)}, capRecord{arubaAllocation, "13", capUint(16000)},
		capRecord{arubaDraw, "13", capUint(9600)}, capRecord{arubaClass, "13", capUint(4)},
		capRecord{arubaPowerState, "14", capUint(2)}, capRecord{arubaPowerReason, "14", capUint(6)},
		capRecord{arubaCapacity, "0", capUint(400)}, capRecord{arubaConsumption, "0", capUint(95)})
	got, err := c.Power(t.Context())
	if err != nil || len(got.Data) != 2 {
		t.Fatalf("%+v: %v", got, err)
	}
	on, off := got.Data[0], got.Data[1]
	if on.Milliwatts.Value != 9600 || on.AllocatedMilliwatts.Value != 16000 || on.Detection.Value != 3 ||
		on.NegotiatedMilliwatts.State != Unknown || on.Class.Value != 3 || on.Interface.State != Unknown ||
		off.Detection.Value != 4 || off.VendorStatus.Value != "offHardwareError" {
		t.Fatalf("%+v", got)
	}
	supply, err := c.PowerBudgets(t.Context())
	if err != nil || len(supply.Data) != 1 || supply.Data[0].CapacityMilliwatts.Value != 400000 ||
		supply.Data[0].ConsumedMilliwatts.Value != 95000 || supply.Data[0].Key != "0" {
		t.Fatalf("%+v: %v", supply, err)
	}
}

func TestPowerFoundry(t *testing.T) {
	c := powerClient(t, "layer3.foundry", nil,
		capRecord{foundryPowerPort, "15", capUint(15)}, capRecord{foundryAdmin, "15", capUint(3)},
		capRecord{foundryClass, "15", capUint(4)}, capRecord{foundryPDClass, "15", capUint(2)},
		capRecord{foundryLimit, "15", capUint(25000)}, capRecord{foundryDraw, "15", capUint(5200)},
		capRecord{foundryPowerPort, "16", capUint(16)}, capRecord{foundryAdmin, "16", capUint(1)},
		capRecord{foundryPowerPort, "17", capUint(18)}, capRecord{foundryAdmin, "17", capUint(2)})
	got, err := c.Power(t.Context())
	if !errors.Is(err, ErrMalformed) || got.Completion != Partial || len(got.Data) != 2 {
		t.Fatalf("%+v: %v", got, err)
	}
	row := got.Data[0]
	if row.Interface.Value != 15 || row.Class.Value != 2 || row.ConfiguredClass.Value != 4 ||
		row.Milliwatts.Value != 5200 || row.ConfiguredLimitMilliwatts.Value != 25000 || row.Detection.Value != 3 ||
		got.Data[1].Interface.State != Invalid || got.Data[1].Admin.Value != 2 {
		t.Fatalf("%+v", got)
	}
}

func TestPowerBudgetFoundryAllocation(t *testing.T) {
	c := powerClient(t, "layer3.foundry", nil,
		capRecord{foundryCapacity, "1", capUint(80000)}, capRecord{foundryFree, "1", capUint(40000)}, capRecord{foundryMode, "1", capUint(1)},
		capRecord{foundryCapacity, "2", capUint(70000)}, capRecord{foundryFree, "2", capUint(40000)}, capRecord{foundryMode, "2", capUint(2)},
		capRecord{foundryCapacity, "3", capUint(10000)}, capRecord{foundryFree, "3", capUint(11000)})
	got, err := c.PowerBudgets(t.Context())
	if !errors.Is(err, ErrMalformed) || len(got.Data) != 3 || got.Completion != Partial {
		t.Fatalf("%+v: %v", got, err)
	}
	if got.Data[0].ReservedMilliwatts.Value != 40000 || got.Data[0].ConsumedMilliwatts.State != Unknown ||
		got.Data[1].ConsumedMilliwatts.Value != 30000 || got.Data[1].ReservedMilliwatts.State != Unknown ||
		got.Data[2].FreeMilliwatts.State != Invalid {
		t.Fatalf("%+v", got)
	}
}

func TestPowerFallbackAlcatel(t *testing.T) {
	c := powerClient(t, "layer3.alcatellucent", nil,
		capRecord{aluDetection, "1.2", capUint(4)}, capRecord{aluClass, "1.2", capUint(4)},
		capRecord{aluCapacity, "1", capUint(65)}, capRecord{aluStatus, "1", capUint(1)},
		capRecord{aluThreshold, "1", capUint(80)}, capRecord{aluConsumption, "1", capUint(12)})
	got, err := c.Power(t.Context())
	if err != nil || len(got.Data) != 1 || got.Data[0].Class.Value != 3 || got.Data[0].Detection.Value != 3 ||
		got.Data[0].Interface.State != Unknown || got.Data[0].GroupWatts.Value != 65 {
		t.Fatalf("%+v: %v", got, err)
	}
	b, err := c.PowerBudgets(t.Context())
	if err != nil || len(b.Data) != 1 || b.Data[0].Source != aluCapacity || b.Data[0].Status.Value != 1 ||
		b.Data[0].UsageThresholdPercent.Value != 80 || b.Data[0].ConsumedMilliwatts.Value != 12000 {
		t.Fatalf("%+v: %v", b, err)
	}
}

func TestPowerFallbackMikrotik(t *testing.T) {
	for _, coverage := range []Completion{Complete, Partial, Unsupported} {
		c := powerClient(t, "layer3.mikrotik", map[Symbol]Completion{pethPsePortDetectionStatus: coverage},
			capRecord{mtStatus, "14", capUint(3)}, capRecord{mtPower, "14", capUint(29)}, capRecord{ifIndex, "14", capUint(14)},
			capRecord{mtStatus, "15", capUint(250)})
		got, err := c.Power(t.Context())
		if coverage == Partial {
			if !errors.Is(err, ErrIncomplete) || len(got.Data) != 0 || got.Completion != Partial {
				t.Fatalf("%+v: %v", got, err)
			}
			continue
		}
		if err != nil || len(got.Data) != 2 || got.Data[0].Interface.Value != 14 || got.Data[0].Detection.Value != 3 ||
			got.Data[0].Milliwatts.Value != 2900 || got.Data[1].VendorStatus.Value != "250" ||
			got.Data[1].Detection.State != Unknown || got.Data[1].Interface.State != Unknown {
			t.Fatalf("%+v: %v", got, err)
		}
	}
}

func TestPowerStandardLimits(t *testing.T) {
	c := capClient(t, "", nil,
		capRecord{pethPsePortDetectionStatus, "1.4", capUint(3)}, capRecord{pethPsePortPowerClassifications, "1.4", capUint(1)},
		capRecord{pethPsePortDetectionStatus, "1.5", capUint(2)}, capRecord{pethPsePortPowerClassifications, "1.5", capUint(6)},
		capRecord{pethMainPsePower, "1", capUint(320)}, capRecord{pseThreshold, "1", capUint(100)})
	rows, err := c.Power(t.Context())
	if !errors.Is(err, ErrMalformed) || len(rows.Data) != 2 || rows.Completion != Partial ||
		rows.Data[0].Class.State != Present || rows.Data[0].Class.Value != 0 || rows.Data[0].ClassLimitMilliwatts.Value != 12950 ||
		rows.Data[1].Class.State != Invalid || rows.Data[1].ClassLimitMilliwatts.State != Unknown {
		t.Fatalf("%+v %v", rows, err)
	}
	b, err := c.PowerBudgets(t.Context())
	if !errors.Is(err, ErrMalformed) || len(b.Data) != 1 || b.Data[0].UsageThresholdPercent.State != Invalid ||
		b.Data[0].CapacityMilliwatts.Value != 320000 {
		t.Fatalf("%+v %v", b, err)
	}
}
