package driver

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"math"
	"slices"
	"strconv"
	"time"

	"github.com/gatework/snmp/internal/model"
	"github.com/gatework/snmp/internal/query"
	"github.com/gatework/snmp/internal/schema"
)

// A projection lives for one call and one Reader. Column coverage belongs to
// that column alone. Only the primary column creates result rows.
type projection struct {
	reader         Reader
	legacyIPv4     query.Resolver
	bridgeResolver query.Resolver
	columns        map[Symbol]Sample[map[Index]Field[Value]]
	primary        Symbol
	primaryErr     error
	observed       time.Time
	issues         []error
	rowIssue       error
}

// Start a projection. A partial or unrecorded primary is never masked by a
// successful fallback. Complete empty tables can use a legacy alternative.
func project(ctx context.Context, reader Reader, first Symbol, alternatives ...Symbol) *projection {
	t := &projection{reader: reader, columns: make(map[Symbol]Sample[map[Index]Field[Value]])}
	for i, sym := range append([]Symbol{first}, alternatives...) {
		col, err := t.fetch(ctx, sym)
		if t.primary == "" || col.Completion != Unsupported {
			t.primary = sym
		}
		if cancel := ctx.Err(); cancel != nil && !errors.Is(err, cancel) {
			err = errors.Join(err, cancel)
		}
		unavailable := col.Completion == Unsupported && len(col.Data) == 0 && (err == nil || model.Only(err, ErrUnsupported))
		if !unavailable && (err != nil || col.Completion != Complete) {
			if err == nil {
				err = ErrIncomplete
			}
			t.issues = append(t.issues, fmt.Errorf("%s: %w", sym, err))
			break
		}
		if len(col.Data) > 0 {
			break
		}
		if i < len(alternatives) {
			traceFallback(ctx, sym, col.Completion)
		}
	}
	return t
}

// Some agents omit length arcs in address, route and VRF keys. These
// tables use the domain decoders, which validate both index encodings.
// Keep the catalog's strict INDEX check for every other column.
type routingRoots struct{ schema.Catalog }

func (r routingRoots) Check(sym Symbol, column bool) (func(Index) error, error) {
	_, err := r.Catalog.Check(sym, column)
	return nil, err
}

func (t *projection) projectionResolver(sym Symbol) query.Resolver {
	switch sym {
	case dot1dBasePortIfIndex, dot1qPvid:
		if t.bridgeResolver != nil {
			return t.bridgeResolver
		}
	case ipAdEntIfIndex, ipAdEntNetMask:
		if t.legacyIPv4 != nil {
			return t.legacyIPv4
		}
	case ipNetToPhysicalPhysAddress, ipNetToPhysicalType, ipNetToPhysicalState, ipNetToPhysicalRowStatus,
		inetCidrRouteProto, inetCidrRouteIfIndex,
		mplsL3VpnVRFOperStatus, mplsL3VpnVRFDescription, mplsL3VpnVRFRD,
		mplsL3VpnVRFRT, mplsL3VpnIfConfRowStatus:
		return routingRoots{t.directory()}
	}
	return t.directory()
}

func (t *projection) fetch(ctx context.Context, sym Symbol) (Sample[map[Index]Field[Value]], error) {
	spec := query.Column[Value]{Symbol: sym, Decode: copyCell}
	col, err := query.ReadColumn(ctx, t.reader, t.projectionResolver(sym), spec)
	if len(t.columns) == 0 {
		t.observed = col.ObservedAt
	}
	t.columns[sym] = col
	return col, err
}

func (t *projection) load(ctx context.Context, symbols ...Symbol) {
	if len(t.columns[t.primary].Data) == 0 {
		return
	}
	for _, sym := range symbols {
		if _, ok := t.columns[sym]; ok || sym == "" {
			continue
		}
		if err := ctx.Err(); err != nil {
			t.issues = append(t.issues, err)
			return
		}
		col, err := t.fetch(ctx, sym)
		// An unsupported optional column has unknown cells. An interrupted
		// column makes the composite partial even if all desired keys arrived.
		if err != nil && col.Completion != Unsupported {
			t.issues = append(t.issues, fmt.Errorf("%s: %w", sym, err))
		}
	}
}

func (t *projection) keys() []Index { return SortedIndices(t.columns[t.primary].Data) }

func (t *projection) invalid(sym Symbol, k Index) {
	if t.rowIssue == nil {
		t.rowIssue = fmt.Errorf("%s.%s: %w", sym, k, ErrMalformed)
	}
}

func (t *projection) raw(sym Symbol, k Index) Field[Value] {
	col := t.columns[sym]
	if v, ok := col.Data[k]; ok {
		return v
	}
	if col.Completion == Complete {
		return Field[Value]{State: Absent}
	}
	return Field[Value]{State: Unknown}
}

func (t *projection) cell[T any](sym Symbol, k Index, decode query.Decoder[T]) Field[T] {
	raw := t.raw(sym, k)
	if raw.State != Present {
		return Field[T]{State: raw.State}
	}
	v, err := decode(raw.Value)
	if err != nil {
		t.invalid(sym, k)
		return Field[T]{State: Invalid}
	}
	return Field[T]{State: Present, Value: v}
}

func (t *projection) number(sym Symbol, k Index) Field[uint32] { return t.cell(sym, k, unsigned32) }
func (t *projection) text(sym Symbol, k Index) Field[string]   { return t.cell(sym, k, Text) }
func (t *projection) octets(sym Symbol, k Index) Field[[]byte] { return t.cell(sym, k, capOctets) }

func (t *projection) port(sym Symbol, k Index) Field[IfIndex] {
	return t.cell(sym, k, func(v Value) (IfIndex, error) {
		n, err := unsigned32(v)
		if err != nil || !portNumber(n) {
			return 0, ErrMalformed
		}
		return IfIndex(n), nil
	})
}

func (t *projection) finish[T any](rows []T) (Sample[[]T], error) {
	status, err := t.outcome(len(rows) > 0)
	return Sample[[]T]{Data: rows, ObservedAt: t.observed, Completion: status}, err
}

func (t *projection) outcome(hasRows bool) (Completion, error) {
	status := t.columns[t.primary].Completion
	if len(t.issues) > 0 || t.rowIssue != nil {
		if status != Unverified || hasRows {
			status = Partial
		}
		return status, errors.Join(ErrIncomplete, t.rowIssue, errors.Join(t.issues...))
	}
	if status == Unsupported {
		return status, cmp.Or(t.primaryErr, ErrUnsupported)
	}
	return status, nil
}

func capOctets(v Value) ([]byte, error) {
	if v.Kind != Octets {
		return nil, ErrMalformed
	}
	return slices.Clone(v.Bytes), nil
}

func capInt32(v Value) (int32, error) {
	if v.Kind == Unsigned && v.Uint <= math.MaxInt32 {
		return int32(v.Uint), nil
	}
	if v.Kind != Integer || v.Int < math.MinInt32 || v.Int > math.MaxInt32 {
		return 0, ErrMalformed
	}
	return int32(v.Int), nil
}

func numberKey(n uint32) Index { return Index(strconv.FormatUint(uint64(n), 10)) }
func portNumber(n uint32) bool { return n != 0 && n <= math.MaxInt32 }
