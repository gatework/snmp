package change

import (
	"context"
	"errors"
	"fmt"

	"github.com/gatework/snmp/internal/indexcodec"
	"github.com/gatework/snmp/internal/model"
)

// A planner lives for one call. Once any required read fails the remainder
// of the translation is inert, including any subsequent device operations.
type planner struct {
	doc      *Document
	reader   model.Reader
	observed map[model.OID]model.Value
	current  map[model.OID]model.Value
	err      error
}

func (p *planner) fail(err error) {
	if p.err == nil {
		p.err = err
	}
}

func (p *planner) require(ok bool, detail string) {
	if !ok {
		p.fail(fmt.Errorf("%w: %s", ErrConflict, detail))
	}
}

func (p *planner) binding(key string) binding {
	if b, ok := lookup(key); ok {
		return b
	}
	p.fail(fmt.Errorf("%w: field %s", model.ErrUnsupported, key))
	return binding{}
}

func (p *planner) observe(ctx context.Context, key, index string, oid model.OID) model.Value {
	if p.err != nil {
		return model.Value{}
	}
	if v, ok := p.current[oid]; ok {
		return v
	}
	if v, ok := p.observed[oid]; ok {
		return v
	}
	v, err := read(ctx, p.reader, oid)
	if err != nil {
		p.fail(err)
		return model.Value{}
	}
	p.observed[oid] = v
	if p.doc != nil && p.doc.Resolution != nil {
		x := p.doc.Resolution
		x.Fields = append(x.Fields, Input{Key: key, Index: index, Value: v})
	}
	return v
}

func read(ctx context.Context, r model.Reader, oid model.OID) (model.Value, error) {
	if err := ctx.Err(); err != nil {
		return model.Value{}, err
	}
	v, err := r.Read(ctx, oid)
	if canceled := ctx.Err(); canceled != nil && !errors.Is(err, canceled) {
		return model.Value{}, errors.Join(canceled, err)
	}
	if model.OnlyMissing(err) || err == nil && v.Kind == model.Missing {
		// A hidden column cannot prove that a specific row is missing.
		// Untagged misses are retained for v1 and reader compatibility.
		switch v.BERType {
		case 0, 0x81: // noSuchInstance
			return missing(), nil
		case 0x80: // noSuchObject
			return model.Value{}, model.ErrNoSuchObject
		default:
			return model.Value{}, model.ErrMalformed
		}
	}
	if err != nil {
		return model.Value{}, err
	}
	if v.Kind == model.UnknownKind || len(v.Bytes) > 65535 {
		return model.Value{}, model.ErrMalformed
	}
	return v.Clone(), nil
}

func (p *planner) get(ctx context.Context, key, index string) model.Value {
	b := p.binding(key)
	oid, err := resolve(b, index)
	if err != nil {
		p.fail(fmt.Errorf("%s: %w", key, err))
	}
	v := p.observe(ctx, key, index, oid)
	if !b.acceptsObservation(v) {
		p.fail(fmt.Errorf("%s: %w", key, model.ErrMalformed))
		return model.Value{}
	}
	return v
}

func (p *planner) numeric(ctx context.Context, key, index string) int64 {
	v := p.get(ctx, key, index)
	n, err := number(v)
	if err != nil {
		p.fail(fmt.Errorf("%w: required numeric %s", ErrConflict, key))
	}
	return n
}

func (p *planner) table(ctx context.Context, key string, optional bool) map[string]int64 {
	b := p.binding(key)
	if p.err != nil {
		return nil
	}
	if !b.Column || b.OID == "" {
		p.fail(ErrInvalid)
		return nil
	}
	values := make(map[string]int64)
	status, err := p.reader.Walk(ctx, model.OID(b.OID), func(i model.Index, v model.Value) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		idx := string(i)
		oid, e := model.ParseOID(b.OID + "." + idx)
		if e != nil || string(oid) != b.OID+"."+idx || indexcodec.ValidateParts(b.OID, i, b.layout) != nil {
			return ErrInvalid
		}
		if _, ok := values[idx]; ok || len(values) >= 1<<18 {
			return ErrConflict
		}
		if !b.acceptsObservation(v) {
			return fmt.Errorf("%s: %w", key, model.ErrMalformed)
		}
		n, e := number(v)
		if e != nil {
			return e
		}
		if old, ok := p.observed[oid]; ok && !equal(old, v) {
			return ErrConflict
		}
		values[idx] = n
		p.observed[oid] = v.Clone()
		return nil
	})
	if p.doc != nil && p.doc.Resolution != nil {
		x := p.doc.Resolution
		x.Tables = append(x.Tables, Mapping{Key: key, Rows: x.selected(key, values, p.doc.Requests[0])})
	}
	if optional && len(values) == 0 && status.Completion == model.Unsupported && (err == nil || model.Only(err, model.ErrUnsupported)) {
		return nil
	}
	if err != nil || status.Completion != model.Complete {
		p.fail(errors.Join(model.ErrIncomplete, err))
	}
	return values
}

func (p *planner) unique(rows map[string]int64, match func(string, int64) bool, required bool) string {
	var found string
	for index, v := range rows {
		if !match(index, v) {
			continue
		}
		if found != "" {
			p.fail(fmt.Errorf("%w: ambiguous index", ErrConflict))
			return ""
		}
		found = index
	}
	p.require(found != "" || !required, "no matching index")
	return found
}

func (p *planner) reverse(rows map[string]int64, n int64) string {
	return p.unique(rows, func(_ string, v int64) bool { return v == n }, true)
}

func (p *planner) assign(ctx context.Context, key, index string, v model.Value) Assignment {
	a := p.transition(ctx, key, index, v, v)
	p.require(a.Before.Kind != model.Missing, "missing current field "+key)
	return a
}

func (p *planner) transition(ctx context.Context, key, index string, set, after model.Value) Assignment {
	if p.err != nil {
		return Assignment{}
	}
	oid, err := destination(key, index, set)
	if err != nil {
		p.fail(fmt.Errorf("%s: %w", key, err))
		return Assignment{}
	}
	before := p.observe(ctx, key, index, oid)
	p.require(compatible(before, set), "unexpected type for "+key)
	return Assignment{Key: key, Index: index, OID: oid, Before: before, Set: set, After: after}
}

func (p *planner) add(batch ...Assignment) {
	if p.err != nil {
		return
	}
	if len(p.doc.Steps) >= maxSteps {
		p.fail(ErrInvalid)
		return
	}
	seen := make(map[model.OID]bool)
	var changed bool
	for _, a := range batch {
		if seen[a.OID] {
			p.fail(fmt.Errorf("%w: duplicate destination", ErrInvalid))
			return
		}
		seen[a.OID] = true
		changed = changed || !equal(a.Before, a.After)
		p.current[a.OID] = a.After
	}
	if changed {
		p.doc.Steps = append(p.doc.Steps, batch)
	}
}

func (p *planner) set(ctx context.Context, key, index string, value model.Value) {
	p.add(p.assign(ctx, key, index, value))
}

func (p *planner) explicit(ctx context.Context, handler string, q Request) {
	index := int64(q.Interface)
	vid := int64(q.VLAN)
	switch q.Action {
	case PortAdmin, PortSpeed, PortDuplex, PortName:
		p.port(ctx, handler, q, index)
	case CreateVLAN, DeleteVLAN:
		p.lifecycle(ctx, q, vid)
	case VLANName:
		key := p.reverse(p.table(ctx, hpVLANDot1QID, false), vid)
		p.set(ctx, hpVLANIdentName, key, octets([]byte(q.Text)))
	default:
		p.vlan(ctx, handler, q, index, vid)
	}
}
