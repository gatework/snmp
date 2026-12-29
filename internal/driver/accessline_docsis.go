package driver

import (
	"context"
	"errors"
	"math"
	"net/netip"
	"strconv"
	"time"

	"github.com/gatework/snmp/internal/accessline"
	"github.com/gatework/snmp/internal/capability"
	"github.com/gatework/snmp/internal/query"
)

// CableModem reads only sysDescr and applies the discovered DocsisCM
// profile. It does not walk headend or hardware inventory tables.
func (c *Client) CableModem(ctx context.Context) (Sample[Inventory], error) {
	out := Sample[Inventory]{Completion: Unsupported}
	ctx = c.operation(ctx)
	if !c.strategy(ctx).CableModem {
		return out, ErrUnsupported
	}
	out.ObservedAt = time.Now().UTC()
	if r, ok := c.reader.(interface{ SnapshotTime() time.Time }); ok {
		out.ObservedAt = r.SnapshotTime()
	}
	description, err := query.Get(ctx, c.reader, c.Directory, query.Scalar[string]{Symbol: "SNMPv2-MIB::sysDescr", Decode: Text})
	if err != nil || description.State != Present {
		out.Completion = Partial
		if err == nil {
			err = ErrMissing
		}
		return out, errors.Join(ErrIncomplete, err)
	}
	out.Data = accessline.Describe(description.Value)
	out.Completion = Complete
	return out, nil
}

// DOCSISModemStatus is an entry in DOCS-IF-MIB's CMTS status table.
// Channel index zero is a reported unknown interface. AddressType 0 with
// an empty address is a legitimate modem without an assigned address.
type DOCSISModemStatus = accessline.DOCSISModemStatus

// DOCSISRegistration is a DOCS-IF3-MIB registration row. MACDomain
// can be a reported zero when the CMTS has no assigned interface.
type DOCSISRegistration = accessline.DOCSISRegistration

// DOCSISHeadend retains independent observations. A registration ID and
// a legacy status index are separate namespaces even when numerically equal.
type DOCSISHeadend = accessline.DOCSISHeadend

const (
	docsisDomain  Symbol = "DOCS-IF3-MIB::docsIf3CmtsCmRegStatusMdIfIndex"
	docsisType    Symbol = "DOCS-IF-MIB::docsIfCmtsCmStatusInetAddressType"
	docsisAddress Symbol = "DOCS-IF-MIB::docsIfCmtsCmStatusInetAddress"
	docsisDown    Symbol = "DOCS-IF-MIB::docsIfCmtsCmStatusDownChannelIfIndex"
	docsisUp      Symbol = "DOCS-IF-MIB::docsIfCmtsCmStatusUpChannelIfIndex"
)

// DOCSISHeadend reads the CMTS modem status and DOCSIS 3 registration
// columns available on the discovered profile, preserving partial tables.
func (c *Client) DOCSISHeadend(ctx context.Context) (Sample[DOCSISHeadend], error) {
	ctx = c.operation(ctx)
	enabled := c.strategy(ctx).DOCSISHeadend
	modems, err := c.docsisStatus(ctx, enabled)
	t, keys := c.accessColumns(ctx, enabled, docsisDomain)
	rows := make([]DOCSISRegistration, 0, len(keys))
	for _, key := range keys {
		id, e := strconv.ParseUint(string(key), 10, 32)
		if e != nil || id == 0 {
			t.invalid(docsisDomain, key)
			continue
		}
		rows = append(rows, DOCSISRegistration{ID: uint32(id), MACDomain: cell(t, docsisDomain, key, ifIndexOrZero)})
	}
	registrations, regErr := finishProjection(t, rows)
	out := Sample[DOCSISHeadend]{Data: DOCSISHeadend{Modems: modems, Registrations: registrations}, ObservedAt: modems.ObservedAt, Completion: Complete}
	if out.ObservedAt.IsZero() {
		out.ObservedAt = registrations.ObservedAt
	}
	if modems.Completion == Unsupported && registrations.Completion == Unsupported {
		out.Completion = Unsupported
		return out, ErrUnsupported
	}
	if modems.Completion == Unsupported {
		err = nil
	}
	if registrations.Completion == Unsupported {
		regErr = nil
	}
	if err != nil || regErr != nil {
		out.Completion = Partial
	}
	return out, errors.Join(err, regErr)
}

func (c *Client) docsisStatus(ctx context.Context, enabled bool) (Sample[[]DOCSISModemStatus], error) {
	t, keys := c.accessColumns(ctx, enabled, docsisType, docsisAddress, docsisDown, docsisUp)
	rows := make([]DOCSISModemStatus, 0, len(keys))
	for _, key := range keys {
		id, err := strconv.ParseUint(string(key), 10, 31)
		if err != nil || id == 0 {
			t.invalid(docsisType, key)
			continue
		}
		row := DOCSISModemStatus{
			Index: uint32(id), AddressType: t.number(docsisType, key),
			Downstream: cell(t, docsisDown, key, ifIndexOrZero), Upstream: cell(t, docsisUp, key, ifIndexOrZero),
		}
		decodeModemAddress(&row, t, key)
		rows = append(rows, row)
	}
	return finishProjection(t, rows)
}

func ifIndexOrZero(v Value) (IfIndex, error) {
	n, err := unsigned32(v)
	if err != nil || n > math.MaxInt32 {
		return 0, ErrMalformed
	}
	return IfIndex(n), nil
}

func decodeModemAddress(row *DOCSISModemStatus, t *projection, key Index) {
	data := t.octets(docsisAddress, key)
	row.Address.State = data.State
	if data.State != Present {
		return
	}
	if row.AddressType.State != Present {
		row.Address.State = Unknown
		if row.AddressType.State == Absent {
			t.invalid(docsisType, key)
		}
		return
	}
	kind := row.AddressType.Value
	if kind == 0 && len(data.Value) == 0 {
		row.Address.State = Absent
		return
	}
	if kind == 16 && len(data.Value) > 0 && len(data.Value) <= 255 {
		row.DNSName = t.text(docsisAddress, key)
		row.Address.State = Absent
		return
	}
	if len(data.Value) <= 20 {
		arcs := []uint32{kind, uint32(len(data.Value))}
		for _, b := range data.Value {
			arcs = append(arcs, uint32(b))
		}
		if addr, zone, ok := capability.Address(arcs); ok {
			row.Address = Field[netip.Addr]{Value: addr, State: Present}
			row.Zone = zone
			return
		}
	}
	t.invalid(docsisAddress, key)
	row.Address.State = Invalid
}
