package driver

import (
	"context"
	"slices"

	"github.com/gatework/snmp/internal/profile"
	"github.com/gatework/snmp/internal/query"
)

// A projection invokes the same domain algorithm as its typed counterpart.
// Most combine several index spaces. Filtering those as though they were
// one column would silently collapse observations with the same suffix.
func projectionSchemas() map[string]profile.Schema {
	return map[string]profile.Schema{
		"switching.vlan_name":        {Column: true, Kind: Octets, Index: "vlanObservation"},
		"switching.forwarding":       {Column: true, Kind: Unsigned, Index: "forwardingObservation"},
		"topology.neighbors":         {Column: true, Kind: Octets, Index: "neighborObservation"},
		"routing.bindings":           {Column: true, Kind: Octets, Index: "addressObservation"},
		"chassis.serial":             {Column: true, Kind: Octets, Index: "ENTITY-MIB::entPhysicalIndex"},
		"wireless.associations":      {Column: true, Kind: Octets, Index: "stationObservation"},
		"access.authenticator_state": {Column: true, Kind: Unsigned, Index: "ifIndex"},
		"services.vlan":              {Column: true, Kind: Unsigned, Index: "serviceObservation"},
	}
}

func (c *Client) readProjection(ctx context.Context, name string, sel query.Selection) (Sample[[]profile.Row], error) {
	if _, ok := projectionSchemas()[name]; !ok {
		return Sample[[]profile.Row]{Completion: Unsupported}, ErrUnsupported
	}
	if err := checkAlgorithmSelection(name, sel); err != nil {
		return Sample[[]profile.Row]{}, err
	}
	switch name {
	case "switching.vlan_name":
		r, err := c.VLANs(ctx)
		return projectRows(r, vlanNameRow), err
	case "switching.forwarding":
		r, err := c.Forwarding(ctx)
		return projectRows(r, func(f ForwardingEntry) profile.Row {
			return projectedNumber(f.Source, f.Index, f.Interface.State, uint32(f.Interface.Value))
		}), err
	case "topology.neighbors":
		r, err := c.Neighbors(ctx)
		return projectRows(r, func(n Neighbor) profile.Row {
			return projectedOctets(n.Source, n.Key, n.ChassisID.State, n.ChassisID.Value)
		}), err
	case "routing.bindings":
		r, err := c.Bindings(ctx)
		return projectRows(r, func(b NeighborBinding) profile.Row {
			return projectedOctets(b.Source, b.Key, b.PhysicalAddress.State, b.PhysicalAddress.Value)
		}), err
	case "chassis.serial":
		return c.serialProjection(ctx, sel)
	case "wireless.associations":
		r, err := c.Associations(ctx)
		return projectRows(r, func(a Association) profile.Row {
			return projectedOctets(a.Source, a.Key, Present, a.Station)
		}), err
	case "access.authenticator_state":
		return c.authenticatorProjection(ctx, sel)
	case "services.vlan":
		r, err := c.ServiceBindings(ctx)
		return projectRows(r, func(s ServiceBinding) profile.Row {
			return projectedNumber(s.Source, s.Key, Present, s.VLAN)
		}), err
	default:
		return Sample[[]profile.Row]{Completion: Unsupported}, ErrUnsupported
	}
}

// The authenticator state has one source. The controlled port status is a
// separate observation exposed only by the full authentication view.
func (c *Client) authenticatorProjection(ctx context.Context, sel query.Selection) (Sample[[]profile.Row], error) {
	t := c.projectLeaf(ctx, dot1xAuthPaeState, sel)
	var rows []profile.Row
	for _, k := range t.keys() {
		state := t.number(t.primary, k)
		row := projectedNumber(t.primary, k, state.State, state.Value)
		row.Raw = t.raw(t.primary, k)
		rows = append(rows, row)
	}
	return t.finish(rows)
}

// The class establishes each entity's identity. Serial numbers are optional
// in the full chassis view but required when queried as a business method.
func (c *Client) serialProjection(ctx context.Context, sel query.Selection) (Sample[[]profile.Row], error) {
	t := c.projectLeaf(ctx, entPhysicalClass, sel)
	if t.hasPrimaryRow() {
		if err := t.readSelection(ctx, entPhysicalSerialNum, sel); err != nil {
			t.issues = append(t.issues, err)
		}
	}
	var rows []profile.Row
	for _, k := range t.keys() {
		class := t.raw(t.primary, k)
		row := profile.Row{Symbol: entPhysicalSerialNum, Index: k, SourceIndex: k,
			Inputs: []profile.Input{{Symbol: t.primary, Index: k, Raw: class}}}
		if class.State == Present {
			row.Raw = t.raw(entPhysicalSerialNum, k)
			row.Value = methodText(t.text(entPhysicalSerialNum, k))
		} else {
			row.Value.State = class.State
		}
		rows = append(rows, row)
	}
	return t.finish(rows)
}

func projectRows[T any](rows Sample[[]T], convert func(T) profile.Row) Sample[[]profile.Row] {
	result := Sample[[]profile.Row]{Completion: rows.Completion, ObservedAt: rows.ObservedAt}
	for _, record := range rows.Data {
		result.Data = append(result.Data, convert(record))
	}
	return result
}

// The static name column omits a current row's TimeMark. Retain it in
// the business key while preserving the name column's exact source suffix.
func vlanNameRow(v VLAN) profile.Row {
	key := numberKey(uint32(v.Index))
	sym := v.Source
	if v.Domain.State == Present {
		key = componentKey(v.Domain.Value, uint32(v.Index))
	}
	if v.Component.State == Present {
		key = componentKey(v.Component.Value, uint32(v.Index))
	}
	switch sym {
	case dot1qVLANFdbID:
		sym = dot1qVLANStaticName
	case ieeeDatabase:
		sym = ieeeVLANName
	}
	row := projectedOctets(sym, key, v.Name.State, []byte(v.Name.Value))
	if v.TimeMark.State == Present {
		row.Index = numberKey(v.TimeMark.Value) + "." + key
	}
	return row
}

// Domain records don't retain the original BER value. Leave Raw unknown.
func projectedNumber(source Symbol, index Index, state State, value uint32) profile.Row {
	row := profile.Row{Symbol: source, Index: index, SourceIndex: index}
	row.Value.State = state
	if state == Present {
		row.Value.Value = Value{Kind: Unsigned, Uint: uint64(value)}
	}
	return row
}

func projectedOctets(source Symbol, index Index, state State, value []byte) profile.Row {
	row := profile.Row{Symbol: source, Index: index, SourceIndex: index}
	row.Value.State = state
	if state == Present {
		row.Value.Value = Value{Kind: Octets, Bytes: slices.Clone(value)}
	}
	return row
}
