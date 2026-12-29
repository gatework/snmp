package driver

import (
	"context"
	"errors"
	"fmt"
	"math"
	"strconv"

	"github.com/gatework/snmp/internal/model"
	"github.com/gatework/snmp/internal/ports"
	"github.com/gatework/snmp/internal/query"
)

// PortAuthorization contains the numerically ordered, unique authorized
// VLANs observed across all authentication sessions of one interface.
type PortAuthorization = ports.Authorization

// PortSecurity is a row of CISCO-PORT-SECURITY-MIB::cpsIfConfigTable.
// LastMAC is the most recently seen address. A violation is not implied.
type PortSecurity = ports.PortSecurity

// ErrorDisabledPort retains the full CISCO-ERR-DISABLE-MIB index. Cause is
// the MIB enumeration label or the decimal code for an unknown extension.
type ErrorDisabledPort = ports.ErrorDisabledPort

const (
	cafSessionStatus Symbol = "CISCO-AUTH-FRAMEWORK-MIB::cafSessionStatus"
	cafSessionMAC    Symbol = "CISCO-AUTH-FRAMEWORK-MIB::cafSessionClientMacAddress"
	cafSessionVLAN   Symbol = "CISCO-AUTH-FRAMEWORK-MIB::cafSessionAuthVlan"
	disableCause     Symbol = "CISCO-ERR-DISABLE-MIB::cErrDisableIfStatusCause"
)

// securityColumn verifies the selected MIB definition and row layout.
func (c *Client) securityColumn(ctx context.Context, sym Symbol, allowed bool) (numberColumn, error) {
	if err := c.CheckOpen(ctx); err != nil {
		return numberColumn{}, err
	}
	if !allowed {
		return numberColumn{Completion: Unsupported}, ErrUnsupported
	}
	return query.ReadColumn(ctx, c.reader, c.Directory, query.Column[uint32]{Symbol: sym, Decode: unsigned32})
}

// AuthorizationSessions returns a typed row for each authentication session.
func (c *Client) AuthorizationSessions(ctx context.Context) (Sample[[]ports.AuthorizationSession], error) {
	ctx = c.operation(ctx)
	if err := c.CheckOpen(ctx); err != nil {
		return Sample[[]ports.AuthorizationSession]{}, err
	}
	if !c.strategy(ctx).switching.Authorization {
		return Sample[[]ports.AuthorizationSession]{Completion: Unsupported}, ErrUnsupported
	}
	// The applied VLAN may be unavailable even for authorized clients.
	t := &projection{primary: cafSessionVLAN, reader: c.reader, columns: make(map[Symbol]Sample[map[Index]Field[Value]])}
	keys := make(map[Index]bool)
	for _, sym := range []Symbol{cafSessionVLAN, cafSessionMAC, cafSessionStatus} {
		col, err := t.fetch(ctx, sym)
		if col.Completion == Unsupported && len(col.Data) == 0 && (err == nil || model.Only(err, ErrUnsupported)) {
			continue
		}
		if t.columns[t.primary].Completion == Unsupported {
			t.primary = sym
		}
		if err != nil {
			t.issues = append(t.issues, err)
		}
		for k := range col.Data {
			keys[k] = true
		}
	}
	var rows []ports.AuthorizationSession
	for _, k := range SortedIndices(keys) {
		row, err := ports.Session(k)
		if err != nil {
			t.invalid(t.primary, k)
			continue
		}
		v := t.number(cafSessionVLAN, k)
		row.VLAN = Field[VLANIndex]{State: v.State, Value: VLANIndex(v.Value)}
		if v.State == Present && v.Value > 4095 {
			t.invalid(cafSessionVLAN, k)
			row.VLAN = Field[VLANIndex]{State: Invalid}
		}
		row.Status = t.number(cafSessionStatus, k)
		if row.Status.State == Present && (row.Status.Value == 0 || row.Status.Value > 7) {
			t.invalid(cafSessionStatus, k)
			row.Status = Field[uint32]{State: Invalid}
		}
		row.ClientMAC = cell(t, cafSessionMAC, k, lagMAC)
		rows = append(rows, row)
	}
	return finishProjection(t, rows)
}

// AuthorizedVLANs returns sorted distinct assignments from all sessions.
func (c *Client) AuthorizedVLANs(ctx context.Context) (Sample[[]PortAuthorization], error) {
	s, err := c.AuthorizationSessions(ctx)
	return Sample[[]PortAuthorization]{Data: ports.AuthorizedVLANs(s.Data), ObservedAt: s.ObservedAt, Completion: s.Completion}, err
}

// ErrorDisabled keeps separate interface-level and VLAN-specific causes.
func (c *Client) ErrorDisabled(ctx context.Context) (Sample[[]ErrorDisabledPort], error) {
	ctx = c.operation(ctx)
	s, err := c.securityColumn(ctx, disableCause, c.strategy(ctx).switching.PortSecurity)
	out := Sample[[]ErrorDisabledPort]{ObservedAt: s.ObservedAt, Completion: s.Completion}
	if len(s.Data) == 0 {
		return out, err
	}
	leaf, _ := c.Directory.Lookup(disableCause)
	labels := make(map[int64]string, len(leaf.Enums))
	for name, id := range leaf.Enums {
		labels[id] = name
	}
	for _, k := range SortedIndices(s.Data) {
		a, e := indexParts(k, 2)
		if e != nil || !portNumber(a[0]) || a[1] > 4095 {
			err = malformedSecurityRow(err, disableCause, k)
			out.Completion = Partial
			continue
		}
		f := s.Data[k]
		if f.State == Present && !portNumber(f.Value) {
			f = Field[uint32]{State: Invalid}
			err = malformedSecurityRow(err, disableCause, k)
			out.Completion = Partial
		}
		row := ErrorDisabledPort{Interface: IfIndex(a[0]), VLAN: VLANIndex(a[1]), CauseID: f}
		row.Cause.State = f.State
		if f.State == Present {
			row.Cause.Value = labels[int64(f.Value)]
			if row.Cause.Value == "" {
				row.Cause.Value = strconv.FormatUint(uint64(f.Value), 10)
			}
		}
		out.Data = append(out.Data, row)
	}
	return out, err
}

// Preserve transport errors but bound diagnostics independently of table size.
func malformedSecurityRow(err error, name Symbol, k Index) error {
	if errors.Is(err, ErrMalformed) {
		return err
	}
	return errors.Join(err, ErrIncomplete, fmt.Errorf("%s.%s: %w", name, k, ErrMalformed))
}

const (
	cpsBase           = "CISCO-PORT-SECURITY-MIB::cpsIf"
	cpsEnable  Symbol = cpsBase + "PortSecurityEnable"
	cpsStatus  Symbol = cpsBase + "PortSecurityStatus"
	cpsSticky  Symbol = cpsBase + "StickyEnable"
	cpsAction  Symbol = cpsBase + "ViolationAction"
	cpsCount   Symbol = cpsBase + "ViolationCount"
	cpsMaximum Symbol = cpsBase + "MaxSecureMacAddr"
	cpsCurrent Symbol = cpsBase + "CurrentSecureMacAddrCount"
	cpsMAC     Symbol = cpsBase + "SecureLastMacAddress"
)

// PortSecurity reads only the configuration table selected by the active
// device. No scan of unrelated security or authentication tables is needed.
func (c *Client) PortSecurity(ctx context.Context) (Sample[[]PortSecurity], error) {
	ctx = c.operation(ctx)
	if err := c.CheckOpen(ctx); err != nil {
		return Sample[[]PortSecurity]{}, err
	}
	if !c.strategy(ctx).switching.PortSecurity {
		return Sample[[]PortSecurity]{Completion: Unsupported}, ErrUnsupported
	}
	t := c.nativeProjection(ctx, cpsEnable, cpsStatus, cpsAction, cpsCount, cpsCurrent, cpsMaximum, cpsSticky, cpsMAC)
	var rows []PortSecurity
	for _, k := range t.keys() {
		id, err := ParseIfIndex(k)
		if err != nil {
			t.invalid(cpsEnable, k)
			continue
		}
		rows = append(rows, PortSecurity{
			Interface:       id,
			Enabled:         cell(t, cpsEnable, k, securityTruth),
			Sticky:          cell(t, cpsSticky, k, securityTruth),
			Status:          cell(t, cpsStatus, k, positiveInt32),
			ViolationAction: cell(t, cpsAction, k, positiveInt32),
			MaxSecureMACs:   cell(t, cpsMaximum, k, positiveInt32),
			SecureMACCount:  cell(t, cpsCurrent, k, nonnegativeInt32),
			ViolationCount:  t.number(cpsCount, k),
			LastMAC:         cell(t, cpsMAC, k, MAC),
		})
	}
	return finishProjection(t, rows)
}

func securityTruth(v Value) (bool, error) {
	n, e := unsigned32(v)
	if e != nil || (n != 1 && n != 2) {
		return false, ErrMalformed
	}
	return n == 1, nil
}

func nonnegativeInt32(v Value) (uint32, error) {
	n, e := unsigned32(v)
	if e != nil || n > math.MaxInt32 {
		return 0, ErrMalformed
	}
	return n, nil
}

func positiveInt32(v Value) (uint32, error) {
	n, e := nonnegativeInt32(v)
	if e != nil || n == 0 {
		return 0, ErrMalformed
	}
	return n, nil
}
