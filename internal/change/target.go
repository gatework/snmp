package change

import (
	"context"
	"errors"
	"math"
	"strings"

	"github.com/gatework/snmp/internal/model"
)

// The switch port is a device-local number. Only a complete, unambiguous
// reverse mapping may convert an ifIndex into a SET instance.
func (p *planner) switchPort(ctx context.Context, index int64) string {
	rows := p.table(ctx, swPortIfIndex, false)
	for _, id := range rows {
		p.require(id > 0 && id <= math.MaxInt32, "invalid switch port mapping")
	}
	return p.reverse(rows, index)
}

func (p *planner) mediaIndex(ctx context.Context, q Request) string {
	rows := p.table(ctx, ifMauIfIndex, false)
	return p.unique(rows, func(row string, id int64) bool {
		// Validate both the composite INDEX and the returned ifIndex. A
		// malformed row must never disappear from an ambiguity check.
		iface, mau, ok := strings.Cut(row, ".")
		p.require(ok && decimal(id) == iface, "inconsistent MAU interface")
		return id == int64(q.Interface) && (q.MAU == 0 || mau == decimal(int64(q.MAU)))
	}, true)
}

// Forced media must describe the type and negotiation mode on the same
// instance. One of the two fields may already be correct.
func (d Document) validateMedia() error {
	q := d.Requests[0]
	first := d.Steps[0][0]
	iface, mau, ok := strings.Cut(first.Index, ".")
	if !ok || iface != q.portIndex() || (q.MAU != 0 && mau != decimal(int64(q.MAU))) {
		return ErrInvalid
	}
	if q.automatic() {
		if len(d.Steps) != 1 || len(d.Steps[0]) != 1 || len(d.Effects) > 0 || first.Key != ifMauAutoNegAdminStatus || !equal(first.Set, integer(1)) || !equal(first.After, first.Set) {
			return ErrInvalid
		}
		return nil
	}
	if len(d.Steps)+len(d.Effects) != 2 {
		return ErrInvalid
	}
	for _, step := range d.Steps {
		if len(step) != 1 || step[0].Index != first.Index || !equal(step[0].After, step[0].Set) {
			return ErrInvalid
		}
	}
	if len(d.Steps) == 2 && first.Key != ifMauDefaultType {
		return ErrInvalid
	}
	for _, effect := range d.Effects {
		oid, err := destination(effect.Key, effect.Index, effect.Expected)
		if err != nil || effect.Index != first.Index || effect.OID != oid {
			return ErrInvalid
		}
	}
	var forced, disabled bool
	for _, a := range d.Final() {
		switch a.Key {
		case ifMauDefaultType:
			speed, duplex := mediaType(a.After)
			forced = speed != 0 && ((q.Action == PortSpeed && q.Mbps == speed) || (q.Action == PortDuplex && q.Duplex == duplex))
		case ifMauAutoNegAdminStatus:
			disabled = equal(a.After, integer(2))
		}
	}
	if !forced || !disabled {
		return ErrInvalid
	}
	return nil
}

// The unchanged field or the preceding phase must still satisfy the
// reviewed configuration immediately before the next SET.
func (d Document) mediaGuard(i int) []Assignment {
	switch d.Steps[i][0].Key {
	case ifMauDefaultType, ifMauAutoNegAdminStatus:
		if i > 0 {
			return d.Steps[i-1]
		}
		if len(d.Effects) == 1 {
			e := d.Effects[0]
			return []Assignment{{Key: e.Key, Index: e.Index, OID: e.OID, After: e.Expected}}
		}
	}
	return nil
}

// A later destructive step is safe only while its prerequisites remain true.
// E.g. an HP switch must have joined the new VLAN before leaving the old one.
// Membership tables resolved as mappings are checked separately by checkTarget.
func (d Document) preGuard(i int) []Assignment {
	if d.Resolution == nil {
		return nil
	}
	switch d.Resolution.Branch {
	case "rapid":
		phase := Document{Steps: d.Steps[:i]}
		checks := phase.Final()
		q, step := d.Requests[0], d.Steps[i][0]
		if q.Action == PortVLAN && step.Key == rcVLANPortMembers && step.Index != q.vlanIndex() {
			// The old membership is selected by the PVID, even when the
			// destination was already joined. Only the later PVID step may
			// move that identity. Its Before value is the reviewed selector.
			pvid := d.Steps[len(d.Steps)-1][0]
			pvid.After = pvid.Before
			checks = append(checks, pvid)
		}
		return checks
	case bridgeBranch:
		phase := Document{Steps: d.Steps[:i]}
		if i > 0 && d.Resolution.Resolver == "hp" {
			phase.Effects = d.Effects
		}
		return phase.Final()
	default:
		return d.mediaGuard(i)
	}
}

func (d Document) prepare(ctx context.Context, r model.Reader, i int) ([]model.VarBind, int, error) {
	bindings, err := Prepare(ctx, r, d.Steps[i], i > 0)
	if err != nil {
		return nil, 0, err
	}
	if guard := d.preGuard(i); len(guard) > 0 {
		if _, err := Check(ctx, r, guard); err != nil {
			return nil, 0, errors.Join(ErrConflict, err)
		}
	}
	reads, err := d.checkTarget(ctx, r, i)
	if err != nil {
		return nil, 0, err
	}
	return bindings, reads, nil
}

// A value read at a reused OID cannot establish that the approved interface
// changed. Resolve the mapping on the same fresh reader at every readback.
func (d Document) readback(ctx context.Context, r model.Reader, completed int, step []Assignment) ([]Readback, error) {
	if _, err := d.checkTarget(ctx, r, completed); err != nil {
		return nil, errors.Join(ErrUnverified, err)
	}
	return Check(ctx, r, step)
}
