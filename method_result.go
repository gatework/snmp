package snmp

import (
	"context"
	"errors"
	"iter"
	"slices"

	"github.com/gatework/snmp/internal/driver"
	"github.com/gatework/snmp/internal/model"
	"github.com/gatework/snmp/internal/profile"
)

// MethodInput preserves an individual source cell of a composite method.
type MethodInput = profile.Input

// MethodStage is the last phase reached by an individual method. It is
// independent of the observation's coverage and the state of each cell.
type MethodStage string

const (
	// MethodPending means the query was canceled before it could run.
	MethodPending MethodStage = "pending"
	// MethodIdentity marks a failed prerequisite for platform selection.
	MethodIdentity MethodStage = "identity"
	// MethodScope marks a scope that could not be borrowed or authorized.
	MethodScope MethodStage = "scope"
	// MethodBinding marks local definition, ambiguity or selection errors.
	MethodBinding MethodStage = "binding"
	// MethodReading identifies the observation phase, including partial reads.
	MethodReading MethodStage = "reading"
)

// MethodAttempt describes an evaluated source, join or algorithm. It does
// not indicate a particular packet count. Descriptor.Sources lists candidates.
type MethodAttempt = driver.MethodAttempt

// MethodResult keeps the requested selector separate from its device-specific
// binding. Index is the original zero-based position in CollectionQuery.Methods.
// Attempts are ordered by completion. A fallback never erases failed candidates.
type MethodResult struct {
	Index                        int
	DeviceID                     string
	Scope                        Scope
	Query                        MethodQuery
	CatalogVersion, RulesVersion string
	Descriptor                   MethodDescriptor
	Stage                        MethodStage
	Attempts                     []MethodAttempt
	Sample                       Sample[[]MethodRow]
	Err                          error
}

// Conclusive reports whether the requested observation finished, including
// an explicit noSuchObject from this protocol view. It does not imply a value.
func (r MethodResult) Conclusive() bool {
	if r.Stage != MethodReading {
		return false
	}
	if r.Err == nil {
		return r.Sample.Completion == Complete
	}
	return r.Descriptor.Kind != "business" && r.Sample.Completion == Unsupported && model.Only(r.Err, ErrNoSuchObject)
}

// PresentCount counts normalized values including valid zero and empty text.
func (r MethodResult) PresentCount() int {
	n := 0
	for _, row := range r.Sample.Data {
		if row.Value.State == Present {
			n++
		}
	}
	return n
}

// MethodResults yields detached outcomes, including zero rows and failures,
// in request order. Each additional scope has its own iterator.
func (s *CollectionSnapshot) MethodResults() iter.Seq[MethodResult] {
	return func(yield func(MethodResult) bool) {
		for _, r := range s.results {
			r.Descriptor = r.Descriptor.clone()
			r.Attempts = slices.Clone(r.Attempts)
			r.Sample = cloneMethodSample(r.Sample)
			if !yield(r) {
				return
			}
		}
	}
}

// Method retrieves a detached result of an explicitly requested method.
func (s *CollectionSnapshot) Method(q MethodQuery) (Sample[[]MethodRow], bool) {
	i, ok := s.methods[q]
	if !ok {
		return Sample[[]MethodRow]{}, false
	}
	return cloneMethodSample(s.results[i].Sample), true
}

func cloneMethodSample(sample Sample[[]MethodRow]) Sample[[]MethodRow] {
	sample.Data = slices.Clone(sample.Data)
	for i := range sample.Data {
		row := &sample.Data[i]
		row.Raw.Value = row.Raw.Value.Clone()
		row.Inputs = slices.Clone(row.Inputs)
		for j := range row.Inputs {
			row.Inputs[j].Raw.Value = row.Inputs[j].Raw.Value.Clone()
		}
		row.Value.Value = row.Value.Value.Clone()
	}
	return sample
}

// Bind each input in its own view. A numeric instance and a qualified leaf
// with Exact may share the very same outcome, including a failed request.
// No outcome here can satisfy a broader selection, join or another scope.
func (s *CollectionSnapshot) collectMethods(ctx context.Context, d *Device, inputs []MethodQuery, blocked MethodStage, issue error) {
	if len(inputs) == 0 {
		return
	}
	s.methods = make(map[MethodQuery]int, len(inputs))
	s.results = make([]MethodResult, len(inputs))
	seen := make(map[MethodQuery]int, len(inputs))
	rules := driver.NativeRulesVersion()
	if lib := d.owner.options.library; lib != nil {
		rules += "/" + lib.Version()
	}
	allowDirect := blocked == MethodIdentity && s.scope == d.scope && model.OnlyMissing(issue)
	for i, item := range inputs {
		s.methods[item] = i
		r := &s.results[i]
		r.Index, r.Query, r.Scope = i, item, s.scope
		r.DeviceID = d.owner.options.deviceID
		r.CatalogVersion, r.RulesVersion = d.Catalog().Version(), rules
		switch {
		case issue != nil && (!allowDirect || !directMethodName(item.Name)):
			r.Stage, r.Err = blocked, issue
		case ctx.Err() != nil:
			r.Stage, r.Err = MethodPending, ctx.Err()
		default:
			s.runMethod(ctx, d, r, seen)
		}
		s.coverage = append(s.coverage, Coverage{Scope: s.scope, Domain: "method/" + item.Name, Query: item, Completion: r.Sample.Completion, ObservedAt: r.Sample.ObservedAt, Err: r.Err})
	}
}

func (s *CollectionSnapshot) runMethod(ctx context.Context, d *Device, r *MethodResult, seen map[MethodQuery]int) {
	m, err := d.Methods().Bind(r.Query)
	if err != nil {
		r.Stage, r.Err = MethodBinding, err
		return
	}
	r.Descriptor = m.desc
	r.Stage = MethodReading
	if m.desc.Kind != "business" {
		sel := m.selection()
		key := MethodQuery{Name: m.desc.Name, Exact: sel.Exact, Prefix: sel.Prefix}
		if i, ok := seen[key]; ok {
			prev := &s.results[i]
			r.Sample, r.Attempts, r.Err = prev.Sample, prev.Attempts, prev.Err
			return
		}
		seen[key] = r.Index
	}
	m.trace = &r.Attempts
	r.Sample, r.Err = m.Read(ctx)
	if r.Err == nil && r.Sample.Completion != Complete {
		r.Err = ErrIncomplete
	}
	if r.Err != nil && r.Sample.Completion == Complete {
		r.Sample.Completion = Partial
	}
	if m.desc.Kind == "table" && ctx.Err() != nil && errors.Is(r.Err, ctx.Err()) {
		for _, src := range m.desc.Sources[len(r.Attempts):] {
			r.Attempts = append(r.Attempts, MethodAttempt{Symbol: src.Symbol, Exact: m.desc.Exact, Prefix: m.desc.Prefix, Err: ctx.Err()})
		}
	}
}
