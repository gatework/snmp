package driver

import (
	"context"
	"errors"
	"fmt"

	"github.com/gatework/snmp/internal/model"
	"github.com/gatework/snmp/internal/query"
	"github.com/gatework/snmp/internal/switching"
)

// ForwardingEntry retains the source table and original suffix, including
// vendor-specific VSI and VLAN fields. A shared FDB can have several VLANs.
type ForwardingEntry = switching.ForwardingEntry

type numberColumn = Sample[map[Index]Field[uint32]]

func (c *Client) bridgeColumn(ctx context.Context, sym Symbol) (numberColumn, error) {
	var resolver query.Resolver = c.Directory
	if (sym == dot1dBasePortIfIndex || sym == dot1qPvid) && c.strategy(ctx).switching.platform == "layer3.sonic" {
		resolver = sonicBridge{c.Directory}
	}
	col, err := query.ReadColumn(ctx, c.reader, resolver, query.Column[uint32]{Symbol: sym, Decode: unsigned32})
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

// Forwarding reads one selected table and, on Huawei, its independent
// dynamic table. Identical MACs may have different bindings.
func (c *Client) Forwarding(ctx context.Context) (Sample[[]ForwardingEntry], error) {
	// Reuse the caller's column cache during collection. On a standalone
	// read the forwarding and status columns are each consumed only once.
	ctx = c.operation(ctx)
	return c.strategy(ctx).switching.forwarding.read(c, ctx)
}

func (c *Client) combinedForwarding(ctx context.Context) (Sample[[]ForwardingEntry], error) {
	private, err := c.huaweiForwarding(ctx)
	if ctx.Err() != nil {
		return finishForwarding(private, err, ctx.Err())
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

// forwardingSources is shared by the reader and the capability description.
// Huawei augments a standard table; the other platforms select a single source.
func (s switchingDriver) forwardingSources() []Symbol {
	switch s.platform {
	case "layer3.extreme":
		return []Symbol{qBridgeFDB, extremeEXOSFDB, bridgeFDB, extremeLegacyFDB}
	case "layer3.huawei":
		return []Symbol{huaweiFDB, qBridgeFDB, bridgeFDB}
	default:
		return []Symbol{qBridgeFDB, bridgeFDB}
	}
}

// An interrupted traversal, replay miss or mixed error never activates a fallback.
func (c *Client) standardForwarding(ctx context.Context) (Sample[[]ForwardingEntry], error) {
	var out, empty Sample[[]ForwardingEntry]
	var err error
	sources := c.strategy(ctx).switching.forwardingSources()
	for i, source := range sources {
		switch source {
		case huaweiFDB:
			continue // read independently by combinedForwarding
		case qBridgeFDB:
			out, err = c.standardFDB(ctx, source, qBridgeStatus)
		case bridgeFDB:
			out, err = c.standardFDB(ctx, source, bridgeStatus)
		default:
			out, err = c.extremeForwarding(ctx, source)
		}
		if len(out.Data) > 0 || !(out.Completion == Complete && err == nil || out.Completion == Unsupported && model.Only(err, ErrUnsupported)) {
			return out, err
		}
		if out.Completion == Complete {
			empty = out
		}
		if i+1 < len(sources) {
			if ctx.Err() != nil {
				return finishForwarding(out, ctx.Err())
			}
			traceFallback(ctx, source, out.Completion)
		}
	}
	if empty.Completion == Complete {
		return empty, nil
	}
	return out, err
}

func (c *Client) standardFDB(ctx context.Context, source, status Symbol) (Sample[[]ForwardingEntry], error) {
	fdb, err := c.bridgeColumn(ctx, source)
	out := Sample[[]ForwardingEntry]{ObservedAt: fdb.ObservedAt, Completion: fdb.Completion}
	if len(fdb.Data) == 0 {
		return out, err
	}
	resolver, portErr := c.forwardingPorts(ctx, source)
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
		if e != nil || port.State != Present || !resolver.mode.valid(port.Value) {
			rowErr = fmt.Errorf("%s.%s: %w", source, k, ErrMalformed)
			continue
		}
		x := ForwardingEntry{Scope: c.scope, Key: key, Source: source, Index: k, RawPort: port, VLANs: byID[key.ID.Value]}
		if e = resolver.resolve(&x); e != nil && rowErr == nil {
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
	var sel query.Selection
	if strategy.zeroTimeMark {
		sel.Prefix = "0"
	}
	col, err := query.ReadLeaf(ctx, c.reader, c.Directory, dot1qVLANFdbID, sel)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", dot1qVLANFdbID, err)
	}
	rows := make(map[Index]uint32, len(col.Data))
	for k, v := range col.Data {
		if v.State != Present {
			return nil, ErrIncomplete
		}
		id, err := unsigned32(v.Value)
		if err != nil {
			return nil, err
		}
		rows[k] = id
	}
	return FDBVLANs(rows)
}

func (c *Client) juniperVLANs(ctx context.Context) (map[FDBID][]VLANIndex, bool, error) {
	vlans, err := c.strategyColumn(ctx, juniperVLANTag)
	if vlans.Completion == Unsupported && len(vlans.Data) == 0 && model.Only(err, ErrUnsupported) {
		traceFallback(ctx, juniperVLANTag, vlans.Completion)
		return nil, false, nil
	}
	if err == nil && len(vlans.Data) == 0 {
		traceFallback(ctx, juniperVLANTag, vlans.Completion)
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
