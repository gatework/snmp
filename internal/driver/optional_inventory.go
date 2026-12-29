package driver

import (
	"context"
	"errors"
)

func (c *Client) supplementInventory(ctx context.Context, class string, data *Inventory) error {
	ctx = c.Observation(ctx)
	if class == qnapClass {
		return c.qnapInventory(ctx, data)
	}
	var issues []error
	read := func(key string) sourceData {
		col, err := c.source(ctx, class, key)
		if err != nil {
			issues = append(issues, err)
		}
		return col.Data
	}
	f := fortiAP{inputs: map[string]sourceData{"fap_version": read("fap_version"), "fap_serial": read("fap_serial")}}
	if !fortiModel.MatchString(f.inputs["fap_version"].Scalar.Value.Text) {
		f.inputs["id"] = read("id")
	}
	identity := f.inventory()
	data.Model, data.SerialCandidate, data.Version = identity.Model, identity.SerialCandidate, identity.Version
	return errors.Join(issues...)
}

func (c *Client) maipuEnvironment(ctx context.Context) (Sample[Environment], error) {
	out := Sample[Environment]{ObservedAt: c.session.SnapshotTime(), Completion: Unsupported}
	if err := c.CheckOpen(ctx); err != nil {
		return out, err
	}
	keys := []string{"mp_fan_online", "mp_fan_alarm", "mp_power_type", "mp_power_online", "mp_power_alarm"}
	bindings, ok := supplementBindings(maipuClass, keys, c.Directory)
	if !ok {
		return out, ErrUnsupported
	}
	ctx = c.Observation(ctx)
	inputs := make(map[string]sourceData, len(keys))

	for _, key := range keys {
		b := bindings[key]
		col, err := c.input(ctx, b)
		for _, idx := range SortedIndices(col.Data.Rows) {
			if v := col.Data.Rows[idx]; v.State == Present {
				out.Data.Readings = append(out.Data.Readings, EnvironmentReading{Source: Symbol(b.Symbol), Index: idx, Value: v.Value.Raw})
			}
		}
		if err != nil || col.Completion != Complete {
			out.Completion = Partial
			return out, errors.Join(ErrIncomplete, err)
		}
		inputs[key] = col.Data
	}
	metric := func(key string) Field[string] {
		v := maipuValue(key, inputs)
		return Field[string]{State: v.State, Value: v.Value.Text}
	}
	out.Data.Fan = metric("fan")
	out.Data.PowerSupplies = [2]PowerSupply{
		{Type: metric("ps1_type"), Status: metric("ps1_status")},
		{Type: metric("ps2_type"), Status: metric("ps2_status")},
	}
	out.Completion = Complete
	return out, nil
}
