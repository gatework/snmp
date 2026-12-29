package driver

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/gatework/snmp/internal/model"
	"github.com/gatework/snmp/internal/query"
	"github.com/gatework/snmp/internal/switching"
)

// ForwardingEntry retains the source table and original suffix, including
// vendor-specific VSI and VLAN fields. A shared FDB can have several VLANs.
type ForwardingEntry = switching.ForwardingEntry

type numberColumn = Sample[map[Index]Field[uint32]]

func (c *Client) bridgeColumn(ctx context.Context, sym Symbol) (numberColumn, error) {
	col, err := query.ReadColumn(ctx, c.reader, c.Directory, query.Column[uint32]{Symbol: sym, Decode: unsigned32})
	if err != nil {
		return col, fmt.Errorf("%s: %w", sym, err)
	}
	return col, nil
}

const (
	bridgeFDB     Symbol = "BRIDGE-MIB::dot1dTpFdbPort"
	bridgeStatus  Symbol = "BRIDGE-MIB::dot1dTpFdbStatus"
	qBridgeStatus Symbol = "Q-BRIDGE-MIB::dot1qTpFdbStatus"
)

// Forwarding observes one standard table and, when enabled, the vendor's
// independent dynamic table. Identical MACs may have different bindings.
func (c *Client) Forwarding(ctx context.Context) (Sample[[]ForwardingEntry], error) {
	ctx = c.operation(ctx)
	return c.strategy(ctx).switching.forwarding.read(c, ctx)
}

func (c *Client) combinedForwarding(ctx context.Context) (Sample[[]ForwardingEntry], error) {
	private, err := c.huaweiForwarding(ctx)
	if ctx.Err() != nil {
		return private, errors.Join(err, ctx.Err())
	}
	standardRows, stdErr := c.standardForwarding(ctx)
	if private.Completion == Unsupported && len(private.Data) == 0 && model.Only(err, ErrUnsupported) {
		return standardRows, stdErr
	}
	if standardRows.Completion == Unsupported && len(standardRows.Data) == 0 && model.Only(stdErr, ErrUnsupported) {
		return private, err
	}
	private.Data = append(private.Data, standardRows.Data...)
	return finishForwarding(private, err, stdErr)
}

// Legacy BRIDGE can fill in a missing or complete empty Q-BRIDGE table.
// Interrupted traversal, a replay miss or a mixed error cannot be downgraded.
func (c *Client) standardForwarding(ctx context.Context) (Sample[[]ForwardingEntry], error) {
	fdb, err := c.standardFDB(ctx, qBridgeFDB, qBridgeStatus)
	if len(fdb.Data) != 0 || !(fdb.Completion == Unsupported && model.Only(err, ErrUnsupported) || fdb.Completion == Complete && err == nil) {
		return fdb, err
	}
	old, oldErr := c.standardFDB(ctx, bridgeFDB, bridgeStatus)
	if old.Completion == Unsupported && len(old.Data) == 0 && model.Only(oldErr, ErrUnsupported) && fdb.Completion == Complete {
		return fdb, nil
	}
	return old, oldErr
}

func (c *Client) standardFDB(ctx context.Context, source, status Symbol) (Sample[[]ForwardingEntry], error) {
	fdb, err := c.bridgeColumn(ctx, source)
	out := Sample[[]ForwardingEntry]{ObservedAt: fdb.ObservedAt, Completion: fdb.Completion}
	if len(fdb.Data) == 0 {
		return out, err
	}
	ports, portErr := c.bridgeColumn(ctx, dot1dBasePortIfIndex)
	states, statusErr := c.bridgeColumn(ctx, status)
	if states.Completion == Unsupported && len(states.Data) == 0 && model.Only(statusErr, ErrUnsupported) {
		statusErr = nil
	}
	var byID map[FDBID]switching.VLANSet
	var vlanErr, rowErr error
	if source == qBridgeFDB {
		byID, vlanErr = c.vlanSets(ctx)
	}
	out.Data = make([]ForwardingEntry, 0, len(fdb.Data))
	for _, k := range SortedIndices(fdb.Data) {
		key, e := switching.ParseFDBIndex(k, source == qBridgeFDB)
		port := fdb.Data[k]
		if e != nil || port.State != Present || port.Value > 65535 {
			rowErr = fmt.Errorf("%s.%s: %w", source, k, ErrMalformed)
			continue
		}
		x := ForwardingEntry{Scope: c.scope, Key: key, Source: source, Index: k, Port: BridgePort(port.Value), VLANs: byID[key.ID.Value]}
		if e = switching.ResolvePort(&x, ports); e != nil {
			rowErr = e
		}
		x.Status = forwardingStatus(states, k)
		if x.Status.State == Invalid {
			rowErr = fmt.Errorf("%s.%s: %w", status, k, ErrMalformed)
		}
		out.Data = append(out.Data, x)
	}
	return finishForwarding(out, err, portErr, statusErr, vlanErr, rowErr)
}

func forwardingStatus(states numberColumn, k Index) Field[switching.FDBStatus] {
	raw, ok := states.Data[k]
	if !ok && states.Completion == Complete {
		raw.State = Absent
	}
	status := switching.FDBStatus(raw.Value)
	if raw.State == Present && (status < switching.FDBOther || status > switching.FDBManagement) {
		raw.State = Invalid
	}
	return Field[switching.FDBStatus]{State: raw.State, Value: status}
}

func (c *Client) vlanSets(ctx context.Context) (map[FDBID]switching.VLANSet, error) {
	rows, err := c.vlanIndex(ctx)
	if err != nil {
		return nil, err
	}
	sets := make(map[FDBID]switching.VLANSet, len(rows))
	for id, vlans := range rows {
		sets[id] = switching.NewVLANSet(vlans...)
	}
	return sets, nil
}

func finishForwarding(out Sample[[]ForwardingEntry], issues ...error) (Sample[[]ForwardingEntry], error) {
	if err := errors.Join(issues...); err != nil {
		out.Completion = Partial
		return out, errors.Join(ErrIncomplete, err)
	}
	return out, nil
}

func (c *Client) vlanIndex(ctx context.Context) (map[FDBID][]VLANIndex, error) {
	strategy := c.strategy(ctx).switching
	switch strategy.bridgeVLAN {
	case "":
		return map[FDBID][]VLANIndex{}, nil
	case juniperVLANTag:
		rows, ok, err := c.juniperVLANs(ctx)
		if ok || err != nil {
			return rows, err
		}
	}
	const name = dot1qVLANFdbID
	var col numberColumn
	var err error
	if strategy.zeroTimeMark {
		root, _ := c.Directory.Resolve(name)
		reg, _ := NewRegistry(Object{Symbol: name, OID: root + ".0"})
		col, err = query.ReadColumn(ctx, c.reader, reg, query.Column[uint32]{Symbol: name, Decode: unsigned32})
	} else {
		col, err = c.bridgeColumn(ctx, name)
	}
	if err != nil {
		return nil, err
	}
	rows := make(map[Index]uint32, len(col.Data))
	for k, v := range col.Data {
		if v.State != Present {
			return nil, ErrIncomplete
		}
		if !strings.Contains(string(k), ".") && strategy.zeroTimeMark {
			k = "0." + k
		}
		rows[k] = v.Value
	}
	return FDBVLANs(rows)
}

func (c *Client) juniperVLANs(ctx context.Context) (map[FDBID][]VLANIndex, bool, error) {
	vlans, err := c.strategyColumn(ctx, juniperVLANTag)
	if vlans.Completion == Unsupported && len(vlans.Data) == 0 && model.Only(err, ErrUnsupported) {
		return nil, false, nil
	}
	if err != nil || len(vlans.Data) == 0 {
		return nil, false, err
	}
	ids, err := c.strategyColumn(ctx, juniperDatabaseID)
	if err != nil {
		return nil, false, err
	}
	rows := make(map[Index]uint32)
	for k, v := range vlans.Data {
		vlan, e1 := unsigned32(v.Value)
		fdb, e2 := unsigned32(ids.Data[k].Value)
		if e1 != nil || e2 != nil {
			return nil, false, ErrIncomplete
		}
		key := Index("0.") + numberKey(vlan)
		if prev, ok := rows[key]; ok && prev != fdb {
			return nil, false, ErrMalformed
		}
		rows[key] = fdb
	}
	out, err := FDBVLANs(rows)
	return out, true, err
}
