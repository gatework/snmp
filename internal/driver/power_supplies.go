package driver

import (
	"context"
	"errors"
	"math"

	"github.com/gatework/snmp/internal/ports"
	"github.com/gatework/snmp/internal/query"
)

// PowerBudgets collects one budget per PSE group, unit, slot or chassis.
// A missing capacity row is never fabricated from observed port counts.
func (c *Client) PowerBudgets(ctx context.Context) (Sample[[]ports.PowerBudget], error) {
	ctx = c.operation(ctx)
	strategy := c.strategy(ctx).power
	var t *projection
	switch {
	case strategy.source == tpStatus:
		return c.tpLinkSupply(ctx)
	case strategy.source == arubaPowerState:
		t = project(ctx, c.reader, arubaCapacity)
	case strategy.source == foundryPowerPort:
		t = project(ctx, c.reader, foundryCapacity)
	case strategy.extension == aluDetection:
		t = project(ctx, c.reader, pethMainPsePower, aluCapacity)
	default:
		t = project(ctx, c.reader, pethMainPsePower)
	}
	return t.supplies(ctx)
}

func (t *projection) supplies(ctx context.Context) (Sample[[]ports.PowerBudget], error) {
	var used, status, threshold Symbol
	switch t.primary {
	case foundryCapacity:
		t.load(ctx, foundryFree, foundryMode)
	case arubaCapacity:
		used = arubaConsumption
	case aluCapacity:
		used, status, threshold = aluConsumption, aluStatus, aluThreshold
	default:
		used, status, threshold = pethMainPseConsumptionPower, pseStatus, pseThreshold
	}
	t.load(ctx, used, status, threshold)
	var rows []ports.PowerBudget
	for _, k := range t.keys() {
		idx, err := indexParts(k, 1)
		if err != nil || idx[0] > math.MaxInt32 || (idx[0] == 0 && t.primary != arubaCapacity) {
			t.invalid(t.primary, k)
			continue
		}
		row := ports.PowerBudget{Key: k, Source: t.primary}
		if t.primary == foundryCapacity {
			t.foundrySupply(&row)
		} else {
			row.CapacityMilliwatts = milliwatts(t.number(t.primary, k), 1000)
			row.ConsumedMilliwatts = milliwatts(t.number(used, k), 1000)
			row.Status = t.number(status, k)
			row.UsageThresholdPercent = t.number(threshold, k)
			if v := row.UsageThresholdPercent; v.State == Present && (v.Value < 1 || v.Value > 99) {
				t.invalid(threshold, k)
				row.UsageThresholdPercent = Field[uint32]{State: Invalid}
			}
		}
		rows = append(rows, row)
	}
	return finishProjection(t, rows)
}

func milliwatts(v Field[uint32], scale uint64) Field[uint64] {
	return Field[uint64]{State: v.State, Value: uint64(v.Value) * scale}
}

func (t *projection) foundrySupply(row *ports.PowerBudget) {
	k := row.Key
	row.CapacityMilliwatts = milliwatts(t.number(foundryCapacity, k), 1)
	row.FreeMilliwatts = milliwatts(t.number(foundryFree, k), 1)
	capacity, free := row.CapacityMilliwatts, row.FreeMilliwatts
	if capacity.State != Present || free.State != Present {
		return
	}
	if free.Value > capacity.Value {
		row.FreeMilliwatts = Field[uint64]{State: Invalid}
		t.invalid(foundryFree, k)
		return
	}
	// FDRY-POE-MIB changes the meaning of 'free' with allocation mode.
	difference := Field[uint64]{State: Present, Value: capacity.Value - free.Value}
	switch t.number(foundryMode, k).Value {
	case 1:
		row.ReservedMilliwatts = difference
	case 2:
		row.ConsumedMilliwatts = difference
	}
}

func (c *Client) tpLinkSupply(ctx context.Context) (Sample[[]ports.PowerBudget], error) {
	read := func(s Symbol) (Field[uint32], error) {
		return query.Get(ctx, c.reader, c.Directory, query.Scalar[uint32]{Symbol: s, Decode: unsigned32})
	}
	out := Sample[[]ports.PowerBudget]{ObservedAt: c.SnapshotTime(), Completion: Complete}
	capacity, err := read(tpCapacity)
	if err != nil {
		out.Completion = Unverified
		return out, err
	}
	if capacity.State != Present {
		return out, nil
	}
	used, err := read(tpConsumption)
	out.Data = []ports.PowerBudget{{
		Source: tpCapacity, Key: "0", CapacityMilliwatts: milliwatts(capacity, 100), ConsumedMilliwatts: milliwatts(used, 100),
	}}
	if err != nil {
		out.Completion = Partial
		return out, errors.Join(ErrIncomplete, err)
	}
	return out, nil
}
