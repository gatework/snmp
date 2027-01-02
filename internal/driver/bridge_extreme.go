package driver

import (
	"context"
	"math"

	"github.com/gatework/snmp/internal/switching"
)

const (
	extremeEXOSFDB      Symbol = "EXTREME-FDB-MIB::extremeFdbMacExosFdbPortIfIndex"
	extremeEXOSStatus   Symbol = "EXTREME-FDB-MIB::extremeFdbMacExosFdbStatus"
	extremeLegacyFDB    Symbol = "EXTREME-FDB-MIB::extremeFdbMacFdbPortIfIndex"
	extremeLegacyStatus Symbol = "EXTREME-FDB-MIB::extremeFdbMacFdbStatus"
	extremeLegacyMAC    Symbol = "EXTREME-FDB-MIB::extremeFdbMacFdbMacAddress"
	extremeVLANID       Symbol = "EXTREME-VLAN-MIB::extremeVlanIfVlanId"
)

func (c *Client) extremeForwarding(ctx context.Context, source Symbol) (Sample[[]ForwardingEntry], error) {
	t := project(ctx, c.reader, source)
	if len(t.columns[source].Data) == 0 {
		return t.finish([]ForwardingEntry(nil))
	}
	status := extremeEXOSStatus
	if source == extremeLegacyFDB {
		status = extremeLegacyStatus
		t.load(ctx, extremeLegacyMAC)
	}
	t.load(ctx, status, extremeVLANID)
	resolver, err := c.forwardingPorts(ctx, source)
	if err != nil {
		t.issues = append(t.issues, err)
	}
	keys := t.keys()
	rows := make([]ForwardingEntry, 0, len(keys))
	for _, k := range keys {
		raw := t.number(source, k)
		key, vid, e := t.extremeFDBKey(k)
		if raw.State != Present || raw.Value > math.MaxInt32 || e != nil {
			t.invalid(source, k)
			continue
		}
		row := ForwardingEntry{Scope: c.scope, Key: key, Source: source, Index: k, RawPort: raw}
		row.Status = t.cell(status, k, func(v Value) (switching.FDBStatus, error) {
			n, e := unsigned32(v)
			if e != nil || n < 1 || n > 5 {
				return 0, ErrMalformed
			}
			return switching.FDBStatus(n), nil
		})
		if vlan := t.extremeVLAN(vid); vlan.State == Present {
			row.VLANs = switching.NewVLANSet(vlan.Value)
		}
		if e = resolver.resolve(&row); e != nil && t.rowIssue == nil {
			t.rowIssue = e
		}
		rows = append(rows, row)
	}
	return t.finish(rows)
}

// EXOS indexes rows by MAC and VLAN ifIndex. The legacy table uses a VLAN
// ifIndex and a sequence number. Neither index contains a filtering database.
func (t *projection) extremeFDBKey(k Index) (FDBIndex, uint32, error) {
	key := FDBIndex{ID: Field[FDBID]{State: Absent}}
	if t.primary == extremeLegacyFDB {
		p, e := indexParts(k, 2)
		mac := t.cell(extremeLegacyMAC, k, MAC)
		if e != nil || !portNumber(p[0]) || p[1] > math.MaxInt32 || mac.State != Present {
			return key, 0, ErrMalformed
		}
		key.MAC = [6]byte(mac.Value)
		return key, p[0], nil
	}
	p, e := indexParts(k, 7)
	if e != nil || !portNumber(p[6]) {
		return key, 0, ErrMalformed
	}
	for i, n := range p[:6] {
		if n > 255 {
			return key, 0, ErrMalformed
		}
		key.MAC[i] = byte(n)
	}
	return key, p[6], nil
}

// The vendor object's syntax includes 4095. It is reserved in 802.1Q and
// cannot identify an ingress VLAN or a forwarding candidate.
func (t *projection) extremeVLAN(id uint32) Field[VLANIndex] {
	k := numberKey(id)
	n := t.number(extremeVLANID, k)
	if n.State != Present {
		if t.rowIssue == nil {
			t.rowIssue = ErrIncomplete
		}
		return Field[VLANIndex]{State: n.State}
	}
	if n.Value == 0 || n.Value >= 4095 {
		t.invalid(extremeVLANID, k)
		return Field[VLANIndex]{State: Invalid}
	}
	return Field[VLANIndex]{State: Present, Value: VLANIndex(n.Value)}
}
