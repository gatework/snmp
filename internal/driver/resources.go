package driver

import (
	"context"
	"errors"
	"math"
	"regexp"

	"github.com/gatework/snmp/internal/inventory"
	"github.com/gatework/snmp/internal/query"
)

// ResourceUsage records percent busy and memory sizes in bytes. Total memory
// uses pools for which free memory was observed, as in CiscoStats.
type ResourceUsage = inventory.ResourceUsage

const (
	poolFree  Symbol = "CISCO-MEMORY-POOL-MIB::ciscoMemoryPoolFree"
	poolUsed  Symbol = "CISCO-MEMORY-POOL-MIB::ciscoMemoryPoolUsed"
	flashSize Symbol = "CISCO-FLASH-MIB::ciscoFlashDeviceSize"
)

var romVersion = regexp.MustCompile(`Version ([^,]+),`)

func ciscoStats(id string) bool {
	switch id {
	case "ciscostats", "layer2.aironet", "layer2.c1900", "layer2.c2900", "layer2.catalyst", "layer2.cisco", "layer2.ciscosb", "layer3.c3550", "layer3.c4000", "layer3.c6500", "layer3.c9800", "layer3.cisco", "layer3.ciscoasa", "layer3.ciscofwsm", "layer3.ciscoswitch", "layer3.nexus", "layer7.ciscoips":
		return true
	}
	return false
}

// Resources collects CPU and memory for the supported Cisco profiles.
func (c *Client) Resources(ctx context.Context) (Sample[ResourceUsage], error) {
	out := Sample[ResourceUsage]{ObservedAt: c.session.SnapshotTime(), Completion: Unsupported}
	if !ciscoStats(c.Provider(ctx, "chassis")) {
		return out, ErrUnsupported
	}
	ctx = c.Observation(ctx)
	r := &out.Data
	var issues []error
	for _, pair := range []struct {
		key string
		dst *Field[uint64]
	}{
		{"cpu", &r.Busy5s}, {"cpu_1min", &r.Busy1m}, {"cpu_5min", &r.Busy5m},
		{"mem_free", &r.FreeBytes}, {"mem_used", &r.UsedBytes}, {"mem_total", &r.TotalBytes}, {"flashmem_total", &r.FlashBytes},
	} {
		field, err := c.resourceValue(ctx, pair.key)
		*pair.dst = field
		if err != nil {
			issues = append(issues, err)
		}
	}
	boot, err := c.bootVersion(ctx)
	r.BootVersion = boot
	if err != nil {
		issues = append(issues, err)
	}
	out.Completion = Complete
	if len(issues) > 0 {
		out.Completion = Partial
		return out, errors.Join(ErrIncomplete, errors.Join(issues...))
	}
	return out, nil
}

func (c *Client) bootVersion(ctx context.Context) (Field[string], error) {
	field, err := query.Get(ctx, c.reader, c.Directory, query.Scalar[string]{Symbol: "OLD-CISCO-SYSTEM-MIB::romId", Decode: Text})
	if field.State != Present {
		return field, err
	}
	if m := romVersion.FindStringSubmatch(field.Value); m != nil {
		field.Value = m[1]
		return field, nil
	}
	return Field[string]{State: Absent}, nil
}

func (c *Client) resourceValue(ctx context.Context, key string) (Field[uint64], error) {
	switch key {
	case "cpu":
		return c.busy(ctx, "OLD-CISCO-CPU-MIB::busyPer", "CISCO-PROCESS-MIB::cpmCPUTotal5sec")
	case "cpu_1min":
		return c.busy(ctx, "OLD-CISCO-CPU-MIB::avgBusy1", "CISCO-PROCESS-MIB::cpmCPUTotal1min")
	case "cpu_5min":
		return c.busy(ctx, "OLD-CISCO-CPU-MIB::avgBusy5", "CISCO-PROCESS-MIB::cpmCPUTotal5min")
	case "mem_free":
		return c.poolBytes(ctx, poolFree, false)
	case "mem_used":
		return c.poolBytes(ctx, poolUsed, false)
	case "mem_total":
		return c.poolBytes(ctx, poolFree, true)
	case "flashmem_total":
		return c.poolBytes(ctx, flashSize, false)
	}
	return Field[uint64]{}, ErrUnsupported
}

func (c *Client) busy(ctx context.Context, preferred, fallback Symbol) (Field[uint64], error) {
	dir := c.Directory
	field, err := query.Get(ctx, c.reader, dir, query.Scalar[uint64]{Symbol: preferred, Decode: Uint64})
	if err != nil || field.State != Absent {
		return field, err
	}
	// The release selects CPU 9 on Catalyst devices only as a missing-value fallback.
	if _, err = dir.DecodeIndex(fallback, "9"); err != nil {
		return Field[uint64]{}, err
	}
	root, err := dir.Resolve(fallback)
	if err != nil {
		return Field[uint64]{}, err
	}
	reg, err := NewRegistry(Object{Symbol: fallback, OID: root + ".9"})
	if err != nil {
		return Field[uint64]{}, err
	}
	return query.Get(ctx, c.reader, reg, query.Scalar[uint64]{Symbol: fallback, Decode: Uint64})
}

func (c *Client) poolBytes(ctx context.Context, sym Symbol, total bool) (Field[uint64], error) {
	read := func(s Symbol) (map[Index]Field[uint64], error) {
		col, err := query.ReadColumn(ctx, c.reader, c.Directory, query.Column[uint64]{Symbol: s, Decode: Uint64})
		return col.Data, err
	}
	first, err := read(sym)
	if err != nil {
		return Field[uint64]{}, err
	}
	var used map[Index]Field[uint64]
	if total {
		used, err = read(poolUsed)
		if err != nil {
			return Field[uint64]{}, err
		}
	}
	out := Field[uint64]{State: Absent}
	for k, v := range first {
		if v.State != Present {
			continue
		}
		for _, n := range []uint64{v.Value, used[k].Value} {
			if n > math.MaxUint64-out.Value {
				return Field[uint64]{State: Invalid}, ErrMalformed
			}
			out.Value += n
		}
		out.State = Present
	}
	return out, nil
}
