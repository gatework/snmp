package driver

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/gatework/snmp/internal/capability"
	"github.com/gatework/snmp/internal/model"
	"github.com/gatework/snmp/internal/routing"
)

// NeighborBinding is an ARP or ND observation in one management context.
type NeighborBinding = routing.NeighborBinding

// BindingSource describes the primary column and coverage of one source,
// including any interrupted or malformed optional columns.
type BindingSource struct {
	Source     Symbol
	Completion Completion
	ObservedAt time.Time
	Err        error
}

const (
	ipNetToPhysicalRowStatus Symbol = "IP-MIB::ipNetToPhysicalRowStatus"
	ipv6NetToMediaValid      Symbol = "IPV6-MIB::ipv6NetToMediaValid"
)

type bindingColumns struct{ address, kind, state, valid Symbol }

// Bindings retains all observations. Duplicate addresses across protocols,
// interfaces and zones must remain available to correlation.
func (c *Client) Bindings(ctx context.Context) (Sample[[]NeighborBinding], error) {
	sample, _, err := c.BindingSources(ctx)
	return sample, err
}

// BindingSources reads the standard combined, IPv4 and IPv6 sources
// independently. A populated source cannot exclude another address family.
func (c *Client) BindingSources(ctx context.Context) (Sample[[]NeighborBinding], []BindingSource, error) {
	ctx = c.operation(ctx)
	tables := []bindingColumns{
		{ipNetToPhysicalPhysAddress, ipNetToPhysicalType, ipNetToPhysicalState, ipNetToPhysicalRowStatus},
		{address: ipNetToMediaPhysAddress, kind: "IP-MIB::ipNetToMediaType"},
		{vrfIPv6MAC, "IPV6-MIB::ipv6NetToMediaType", "IPV6-MIB::ipv6IfNetToMediaState", ipv6NetToMediaValid},
	}
	if ciscoRouting(c.Provider(ctx, "routing")) {
		tables = append(tables, bindingColumns{address: vrfCiscoMAC, kind: "CISCO-IETF-IP-MIB::cInetNetToMediaType", state: "CISCO-IETF-IP-MIB::cInetNetToMediaState"})
	}
	var batch networkRows[NeighborBinding]
	var sources []BindingSource
	for i := 0; i < len(tables); i++ {
		if ctx.Err() != nil {
			break
		}
		table := tables[i]
		rows, err := c.readBindings(ctx, table)
		sources = append(sources, BindingSource{Source: table.address, Completion: rows.Completion, ObservedAt: rows.ObservedAt, Err: err})
		batch.add(rows, err)
		if table.address == ipNetToMediaPhysAddress && len(rows.Data) == 0 &&
			(rows.Completion == Complete && err == nil || rows.Completion == Unsupported && model.Only(err, ErrUnsupported)) {
			tables = append(tables, bindingColumns{address: vrfOldARPMAC})
		}
	}
	out, err := batch.finish(ctx)
	return out, sources, err
}

// networkRows merges observations only, never table indexes. A failed
// source stays visible even when another supplies all the requested rows.
type networkRows[T any] struct {
	rows   Sample[[]T]
	issues []error
}

func (b *networkRows[T]) add(rows Sample[[]T], err error) {
	if b.rows.ObservedAt.IsZero() {
		b.rows.ObservedAt = rows.ObservedAt
	}
	if rows.Completion == Unsupported && len(rows.Data) == 0 && model.Only(err, ErrUnsupported) {
		return
	}
	if b.rows.Data == nil {
		b.rows.Data = rows.Data
	} else {
		b.rows.Data = append(b.rows.Data, rows.Data...)
	}
	if err != nil {
		b.issues = append(b.issues, err)
	}
	if rows.Completion == Complete || rows.Completion == Partial || len(rows.Data) > 0 {
		b.rows.Completion = Complete
	}
}

func (b *networkRows[T]) finish(ctx context.Context) (Sample[[]T], error) {
	if err := ctx.Err(); err != nil {
		b.issues = append(b.issues, err)
	}
	if len(b.issues) > 0 {
		if b.rows.Completion != Unverified {
			b.rows.Completion = Partial
		}
		return b.rows, errors.Join(ErrIncomplete, errors.Join(b.issues...))
	}
	if b.rows.Completion == Unverified {
		b.rows.Completion = Unsupported
		return b.rows, ErrUnsupported
	}
	return b.rows, nil
}

func (c *Client) readBindings(ctx context.Context, table bindingColumns) (Sample[[]NeighborBinding], error) {
	t := project(ctx, c.reader, table.address)
	t.load(ctx, table.kind, table.state, table.valid)
	rows := make([]NeighborBinding, 0, len(t.columns[t.primary].Data))
	for _, k := range t.keys() {
		row, ok := bindingKey(t.primary, k)
		if !ok {
			t.invalid(t.primary, k)
			continue
		}
		row.Scope = c.scope
		row.PhysicalAddress = t.octets(t.primary, k)
		row.Type = t.number(table.kind, k)
		row.State = t.number(table.state, k)
		if table.valid != "" {
			row.Valid = cell(t, table.valid, k, func(v Value) (bool, error) {
				n, err := unsigned32(v)
				if err != nil || n == 0 || n > 3 || table.valid == ipv6NetToMediaValid && n == 3 {
					return false, ErrMalformed
				}
				return n == 1, nil
			})
		}
		rows = append(rows, row)
	}
	sample, err := finishProjection(t, rows)
	if err != nil {
		err = fmt.Errorf("%s: %w", table.address, err)
	}
	return sample, err
}

func bindingKey(source Symbol, k Index) (NeighborBinding, bool) {
	arcs, ok := capability.Arcs(string(k))
	if !ok || len(arcs) < 3 || !portNumber(arcs[0]) {
		return NeighborBinding{}, false
	}
	row := NeighborBinding{Source: source, Key: k, Interface: IfIndex(arcs[0])}
	addr := arcs[1:]
	switch source {
	case ipNetToPhysicalPhysAddress, vrfCiscoMAC:
		row.AddressType = uint8(addr[0])
		// Some agents omit the length arc, but their InetAddressType still
		// determines one exact size. Never reinterpret a malformed length.
		if len(addr) == 5 && addr[0] == 1 || len(addr) == 17 && addr[0] == 2 {
			addr = append([]uint32{addr[0], uint32(len(addr) - 1)}, addr[1:]...)
		}
		row.Address, row.Zone, ok = capability.Address(addr)
	case vrfIPv6MAC:
		row.AddressType = 2
		row.Address, ok = neighborIP(addr, false)
	case ipNetToMediaPhysAddress, vrfOldARPMAC:
		row.AddressType = 1
		if source == vrfOldARPMAC && len(addr) == 5 && addr[0] == 1 {
			addr = addr[1:]
		}
		row.Address, ok = neighborIP(addr, true)
	default:
		return NeighborBinding{}, false
	}
	return row, ok
}
