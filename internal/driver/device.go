package driver

import (
	"context"
	"errors"
	"fmt"
	"math"
	"time"

	"github.com/gatework/snmp/internal/identify"
	"github.com/gatework/snmp/internal/model"
	"github.com/gatework/snmp/internal/ports"
	"github.com/gatework/snmp/internal/query"
	"github.com/gatework/snmp/internal/schema"
)

// System describes a device's observed SNMPv2-MIB system group.
type System identify.System

// Identity extracts the observed discovery fields.
func (s System) Identity() Identity { return identify.System(s).Identity() }

// Profile uses the same read classifier as discovery. Check the containing
// sample before interpreting a classification made with incomplete data.
func (s System) Profile() (Profile, error) {
	p, err := Identify(s.Identity(), Evidence{})
	return p.Profile, err
}

func unsigned32(v Value) (uint32, error) {
	n, e := Uint64(v)
	if e != nil || n > math.MaxUint32 {
		return 0, ErrMalformed
	}
	return uint32(n), nil
}
func services(v Value) (uint8, error) {
	n, e := Uint64(v)
	if e != nil || n > 127 {
		return 0, ErrMalformed
	}
	return uint8(n), nil
}
func objectID(v Value) (OID, error) {
	if v.Kind != ObjectID {
		return "", ErrMalformed
	}
	return ParseOID(string(v.OID))
}
func scalar[T any](ctx context.Context, r Reader, s Symbol, d query.Decoder[T], out *Field[T]) error {
	x, e := query.Get(ctx, r, schema.ForReader(r), query.Scalar[T]{Symbol: s, Decode: d})
	*out = x
	if e != nil {
		return fmt.Errorf("%s: %w", s, e)
	}
	return nil
}

// businessScalar is also used by inventory. A disabled field stays unknown.
// A merged result cannot silently overwrite a scalar.
func businessScalar[T any](ctx context.Context, c *Client, name string, decode query.Decoder[T], dst *Field[T]) error {
	*dst = Field[T]{}
	if m, ok := c.ReadProfile.Lookup(name); ok && m.Describe().Disabled {
		return nil
	}
	rows, err := c.ReadBusiness(ctx, name, query.Selection{})
	if len(rows.Data) > 1 {
		dst.State = Invalid
		return errors.Join(err, ErrMalformed)
	}
	if len(rows.Data) == 1 {
		raw := rows.Data[0].Value
		dst.State = raw.State
		if raw.State == Present {
			v, decodeErr := decode(raw.Value)
			if decodeErr != nil {
				dst.State = Invalid
				return errors.Join(err, decodeErr)
			}
			dst.Value = v
		}
	}
	return err
}

// System collects five system scalars while retaining valid fields on failure.
func (c *Client) System(ctx context.Context) (Sample[System], error) {
	return c.system(ctx, true)
}

// Native discovery and inventory dependencies never call back into read
// rules. A business field can safely use inventory as its implementation.
func (c *Client) system(ctx context.Context, business bool) (Sample[System], error) {
	ctx = c.operation(ctx)
	out := Sample[System]{ObservedAt: time.Now().UTC(), Completion: Complete}
	if r, ok := c.reader.(interface{ SnapshotTime() time.Time }); ok {
		out.ObservedAt = r.SnapshotTime()
	}
	s := &out.Data
	err := errors.Join(
		systemScalar(ctx, c, business, "system.description", "SNMPv2-MIB::sysDescr", Text, &s.Description),
		systemScalar(ctx, c, business, "system.object_id", "SNMPv2-MIB::sysObjectID", objectID, &s.ObjectID),
		scalar(ctx, c.reader, "SNMPv2-MIB::sysUpTime", unsigned32, &s.UptimeTicks),
		systemScalar(ctx, c, business, "system.name", "SNMPv2-MIB::sysName", Text, &s.Name),
		scalar(ctx, c.reader, "SNMPv2-MIB::sysServices", services, &s.Services),
	)
	if err != nil {
		out.Completion = Partial
		err = errors.Join(ErrIncomplete, err)
	}
	return out, err
}

// Interface records ifIndex, the reported names and speed in bit/s.
type Interface = ports.Port

const (
	ifSpeed     Symbol = "IF-MIB::ifSpeed"
	ifHighSpeed Symbol = "IF-MIB::ifHighSpeed"
)

// Interface verifies the instance before consulting any secondary source.
// An exception for one instance says nothing about the rest of the table.
func (c *Client) Interface(ctx context.Context, id IfIndex) (Sample[Interface], error) {
	if !portNumber(uint32(id)) {
		return Sample[Interface]{}, ErrMalformed
	}
	ctx = c.Observation(ctx)
	key := numberKey(uint32(id))
	out := Sample[Interface]{ObservedAt: c.ObservationTime(ctx), Completion: Complete}
	sel := query.Selection{Exact: key}
	index, err := sel.ReadInstance(ctx, c.reader, c.Directory, query.Column[uint32]{Symbol: ifIndex, Decode: unsigned32})
	switch {
	case model.Only(err, ErrUnsupported):
		out.Completion = Unsupported
		return out, err
	case err != nil:
		out.Completion = Partial
		return out, errors.Join(ErrIncomplete, fmt.Errorf("ifIndex.%s: %w", key, err))
	case index.State == Absent:
		return out, ErrMissing
	case index.State != Present || index.Value != uint32(id):
		out.Completion = Partial
		return out, errors.Join(ErrIncomplete, fmt.Errorf("ifIndex.%s: %w", key, ErrMalformed))
	}

	var issues []error
	base := map[Index]Field[uint32]{key: index}
	row := Interface{Index: id}
	row.Description = c.interfaceField(ctx, ifDescr, sel, query.RawText, &issues)
	row.Name = c.readTextColumn(ctx, "ports.name", sel, base, &issues, nil)[key]
	row.Alias = c.readTextColumn(ctx, "ports.alias", sel, base, &issues, nil)[key]
	row.Speed = c.interfaceField(ctx, ifSpeed, sel, unsigned32, &issues)
	if row.Speed.State == Present && row.Speed.Value == math.MaxUint32 {
		row.HighSpeed = c.interfaceField(ctx, ifHighSpeed, sel, unsigned32, &issues)
	}
	out.Data = displayInterface(row, &issues)
	if len(issues) != 0 {
		out.Completion = Partial
		return out, errors.Join(ErrIncomplete, errors.Join(issues...))
	}
	return out, nil
}

func (c *Client) interfaceField[T any](ctx context.Context, s Symbol, sel query.Selection, decode query.Decoder[T], issues *[]error) Field[T] {
	field, err := sel.ReadInstance(ctx, c.reader, c.Directory, query.Column[T]{Symbol: s, Decode: decode})
	if err != nil {
		*issues = append(*issues, fmt.Errorf("%s.%s: %w", s, sel.Exact, err))
	}
	return field
}

// Snapshot keys use the original text, before display normalization.
func displayInterface(row Interface, issues *[]error) Interface {
	row.Name.Value = query.DisplayText(row.Name.Value)
	row.Alias.Value = query.DisplayText(row.Alias.Value)
	row.Description.Value = displayDescription(row.Description.Value)
	row.BPS = ports.BitRate(row.Speed, row.HighSpeed)
	if row.Speed.State == Present && row.Speed.Value == math.MaxUint32 && row.BPS.State != Present {
		*issues = append(*issues, fmt.Errorf("ifHighSpeed.%d: %w", row.Index, ErrIncomplete))
	}
	return row
}

func column[T any](ctx context.Context, r Reader, s Symbol, d query.Decoder[T], base map[Index]Field[uint32], issues *[]error) map[Index]Field[T] {
	dir := schema.ForReader(r)
	col, e := query.ReadColumn(ctx, r, dir, query.Column[T]{Symbol: s, Decode: d})
	if e != nil {
		*issues = append(*issues, fmt.Errorf("%s: %w", s, e))
	}
	for k := range col.Data {
		if _, ok := base[k]; !ok {
			*issues = append(*issues, fmt.Errorf("%s: %w: unmatched row %s", s, ErrMalformed, k))
			break
		}
	}
	if col.Completion == Complete {
		for k := range base {
			if _, ok := col.Data[k]; !ok {
				col.Data[k] = Field[T]{State: Absent}
			}
		}
	}
	return col.Data
}

// Interfaces joins IF-MIB columns on validated ifIndex values. No auxiliary
// row can create a port. Missing required walks remain visible to the caller.
func (c *Client) Interfaces(ctx context.Context) (Sample[[]Interface], error) {
	return c.InterfacesWithKeys(ctx, nil)
}

// InterfacesWithKeys emits key sources only for validated interfaces, in
// interface order. Callers listing interfaces pay no indexing cost.
func (c *Client) InterfacesWithKeys(ctx context.Context, emit func(IfIndex, ports.Source, Field[string])) (Sample[[]Interface], error) {
	ctx = c.operation(ctx)
	indices, e := query.ReadColumn(ctx, c.reader, c.Directory, query.Column[uint32]{Symbol: ifIndex, Decode: unsigned32})
	out := Sample[[]Interface]{Completion: indices.Completion, ObservedAt: indices.ObservedAt}
	if len(indices.Data) == 0 {
		return out, e
	}
	var issues []error
	if e != nil {
		issues = append(issues, e)
	}
	base := indices.Data
	desc := column(ctx, c.reader, ifDescr, query.RawText, base, &issues)
	var namesFrom, aliasesFrom map[Index][]ports.Source
	if emit != nil {
		namesFrom = make(map[Index][]ports.Source, len(base))
		aliasesFrom = make(map[Index][]ports.Source, len(base))
	}
	names := c.readTextColumn(ctx, "ports.name", query.Selection{}, base, &issues, namesFrom)
	alias := c.readTextColumn(ctx, "ports.alias", query.Selection{}, base, &issues, aliasesFrom)
	rates := column(ctx, c.reader, ifSpeed, unsigned32, base, &issues)
	var high map[Index]Field[uint32]
	for _, rate := range rates {
		if rate.State == Present && rate.Value == math.MaxUint32 {
			high = column(ctx, c.reader, ifHighSpeed, unsigned32, base, &issues)
			break
		}
	}

	for _, k := range SortedIndices(base) {
		n, e := ParseIfIndex(k)
		if e != nil || base[k].State != Present || base[k].Value != uint32(n) {
			issues = append(issues, fmt.Errorf("ifIndex.%s: %w", k, ErrMalformed))
			continue
		}
		row := Interface{Index: n, Name: names[k], Alias: alias[k], Description: desc[k], Speed: rates[k], HighSpeed: high[k]}
		if emit != nil {
			for _, source := range namesFrom[k] {
				emit(n, source, row.Name)
			}
			emit(n, ports.Source{Symbol: ifDescr, SourceIndex: k}, row.Description)
			for _, source := range aliasesFrom[k] {
				emit(n, source, row.Alias)
			}
		}
		out.Data = append(out.Data, displayInterface(row, &issues))
	}
	if len(issues) > 0 {
		out.Completion = Partial
		return out, errors.Join(append([]error{ErrIncomplete}, issues...)...)
	}
	return out, nil
}

func systemScalar[T any](ctx context.Context, c *Client, business bool, name string, sym Symbol, decode query.Decoder[T], dst *Field[T]) error {
	if business {
		return businessScalar(ctx, c, name, decode, dst)
	}
	return scalar(ctx, c.reader, sym, decode, dst)
}
