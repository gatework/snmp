package snmp

import (
	"context"
	"errors"
	"fmt"
	"iter"
	"slices"
	"time"

	"github.com/gatework/snmp/internal/model"
)

// CollectionQuery selects business views. Nil selectors perform no work.
// Scopes adds individually authorized contexts to the current observation.
// A failed scope never falls back to the default context.
type CollectionQuery struct {
	Inventory *InventoryQuery
	Ports     *PortQuery
	Counters  *CounterQuery
	Learning  *LearningQuery
	Bindings  *BindingQuery
	Endpoints *EndpointQuery
	Scopes    []Scope
	Methods   []MethodQuery
}

// InventoryQuery requests system, chassis identity and interfaces. Additional
// tables must be selected explicitly, even on recognized devices.
type InventoryQuery struct {
	Entities, Components, Wireless bool
}

// LearningQuery requests the complete forwarding observations for this scope.
type LearningQuery struct{}

// BindingQuery selects address bindings. A VRF selects its confirmed members
// within this context, without implicitly authorizing a context change.
type BindingQuery struct{ VRF string }

// EndpointQuery joins wired and available wireless evidence. The default
// includes IP bindings. MACOnly avoids reading routing tables.
type EndpointQuery struct{ MACOnly bool }

// Coverage describes one requested source independently of its row count.
type Coverage struct {
	Scope      Scope
	Domain     string
	Query      MethodQuery // Original selector for method coverage, zero for other domains.
	Completion Completion
	ObservedAt time.Time
	Err        error
}

func (c Coverage) label() string {
	switch {
	case c.Domain == "scope":
		return string(c.Scope.Kind) + "/" + c.Scope.Name
	case c.Query.Exact != "":
		return c.Domain + " exact=" + string(c.Query.Exact)
	case c.Query.Prefix != "":
		return c.Domain + " prefix=" + string(c.Query.Prefix)
	default:
		return c.Domain
	}
}

// CollectionSnapshot holds one time-bounded observation per authorized scope.
// It owns all data. Lookups do not retain a device or perform I/O.
type CollectionSnapshot struct {
	device    string
	scope     Scope
	protocol  string
	observed  time.Time
	coverage  []Coverage
	scopes    []*CollectionSnapshot
	ports     PortSnapshot
	counters  CounterSnapshot
	inventory InventorySnapshot
	learning  LearningSnapshot
	bindings  BindingSnapshot
	endpoints EndpointSnapshot
	methods   map[MethodQuery]int
	results   []MethodResult
}

// ObservedAt is the start of the observation, not a claim of atomicity.
func (s *CollectionSnapshot) ObservedAt() time.Time { return s.observed }

// Scope returns this observation's logical identity.
func (s *CollectionSnapshot) Scope() Scope { return s.scope }

// ProtocolContext returns the credential-free protocol identity.
func (s *CollectionSnapshot) ProtocolContext() string { return s.protocol }

// Coverage iterates requested sources in observation order.
func (s *CollectionSnapshot) Coverage() iter.Seq[Coverage] { return slices.Values(s.coverage) }

// Scopes iterates additional contexts in request order, including failures.
func (s *CollectionSnapshot) Scopes() iter.Seq[*CollectionSnapshot] {
	return func(yield func(*CollectionSnapshot) bool) {
		for _, child := range s.scopes {
			v := *child
			if !yield(&v) {
				return
			}
		}
	}
}

// Ports provides the observed interfaces, including ignored interfaces.
func (s *CollectionSnapshot) Ports() *PortSnapshot { p := s.ports; return &p }

// Counters returns the recorded counter window, or an unverified zero value.
func (s *CollectionSnapshot) Counters() CounterSnapshot { return s.counters }

// Inventory returns a detached view of the recorded assets.
func (s *CollectionSnapshot) Inventory() InventorySnapshot { return s.inventory }

// Learning returns indexed bridge observations.
func (s *CollectionSnapshot) Learning() LearningSnapshot { return s.learning }

// Bindings returns indexed network layer observations.
func (s *CollectionSnapshot) Bindings() BindingSnapshot { return s.bindings }

// Endpoints returns the correlations for this scope only.
func (s *CollectionSnapshot) Endpoints() EndpointSnapshot { return s.endpoints }

func (d *Device) newCollectionSnapshot() *CollectionSnapshot {
	return &CollectionSnapshot{device: d.engine.DeviceID, scope: d.scope, protocol: d.ProtocolContext()}
}

// Collect merges the selected dependencies and reads each scope synchronously.
// On partial success the returned snapshot and error are both significant.
func (d *Device) Collect(ctx context.Context, q CollectionQuery) (*CollectionSnapshot, error) {
	if err := d.engine.CheckOpen(ctx); err != nil {
		return nil, err
	}
	if err := validateCollectionQuery(q); err != nil {
		return nil, err
	}
	if d.scoped && len(q.Scopes) > 0 {
		return nil, ErrMalformed
	}
	if q.empty() {
		return d.newCollectionSnapshot(), nil
	}
	return d.collect(ctx, q, nil)
}

// A batch may retain direct objects after a completed identity read without
// sufficient facts. No business projection or scope mapping runs in that case.
func (d *Device) collect(ctx context.Context, q CollectionQuery, identityErr error) (*CollectionSnapshot, error) {
	if q.directOnly() || identityErr != nil {
		ctx = d.engine.DirectObservation(ctx)
	}
	ctx = d.engine.Collection(ctx)
	out, err := d.collectOne(ctx, q, identityErr)
	for _, scope := range q.Scopes {
		child, issue := d.collectScope(ctx, q, scope, identityErr)
		status := child.status()
		if issue != nil {
			status = Partial
			err = errors.Join(err, fmt.Errorf("%s %q: %w", scope.Kind, scope.Name, issue))
		}
		out.coverage = append(out.coverage, Coverage{Domain: "scope", Scope: scope, Completion: status, ObservedAt: child.observed, Err: issue})
		out.scopes = append(out.scopes, child)
	}
	return out, err
}

// Keep collection failures separate from a failed authorization lifecycle.
// Data obtained under a rejected or repeated callback must not escape.
func (d *Device) collectScope(ctx context.Context, q CollectionQuery, scope Scope, identityErr error) (*CollectionSnapshot, error) {
	if err := ctx.Err(); err != nil {
		return d.blockedScope(ctx, q, scope, MethodPending, err), err
	}
	if identityErr != nil {
		return d.blockedScope(ctx, q, scope, MethodIdentity, identityErr), identityErr
	}
	var child *CollectionSnapshot
	var readErr error
	err := d.InScope(ctx, scope, func(view *Device) error {
		child, readErr = view.collectOne(view.engine.Observation(ctx), q, nil)
		return nil
	})
	if err != nil {
		issue := errors.Join(err, readErr)
		return d.blockedScope(ctx, q, scope, MethodScope, issue), issue
	}
	return child, readErr
}

func (d *Device) collectOne(ctx context.Context, q CollectionQuery, identityErr error) (*CollectionSnapshot, error) {
	s := d.newCollectionSnapshot()
	s.observed = d.engine.ObservationTime(ctx)
	if identityErr == nil {
		s.collectDomains(ctx, d, q)
	} else {
		s.blockDomains(q, identityErr)
	}
	s.collectMethods(ctx, d, q.Methods, MethodIdentity, identityErr)
	var issues []error
	for i, c := range s.coverage {
		s.coverage[i].Scope = d.scope
		if c.Err != nil {
			issues = append(issues, fmt.Errorf("%s: %w", c.label(), c.Err))
		}
	}
	return s, errors.Join(ctx.Err(), errors.Join(issues...))
}

func (s *CollectionSnapshot) collectDomains(ctx context.Context, d *Device, q CollectionQuery) {
	if q.Counters != nil {
		var err error
		s.counters, err = d.Ports().SampleCounters(ctx, *q.Counters)
		s.coverage = append(s.coverage, Coverage{Domain: "counters", Completion: s.counters.Completion(), ObservedAt: s.counters.StartedAt(), Err: err})
	}
	var pq PortQuery
	var ingress Sample[map[IfIndex]PortPVID]
	memberships := d.Switching().Memberships
	if q.Ports != nil {
		pq = *q.Ports
	}
	if q.Endpoints != nil {
		pq.State = true
		pq.Groups = true
		pq.Neighbors = true
		pq.VLANs = true
		memberships = func(ctx context.Context) (Sample[[]Membership], error) {
			rows, ports, err := d.engine.EndpointVLANs(ctx)
			ingress = ports
			return rows, err
		}
	}
	pq.Forwarding = pq.Forwarding || q.Endpoints != nil || q.Learning != nil
	if q.Ports != nil || q.Inventory != nil || q.Endpoints != nil {
		s.ports = s.observe(ctx, "ports", false, func(ctx context.Context) (Sample[PortSnapshot], error) {
			return d.Ports().snapshot(ctx, pq, memberships)
		}).Data
		s.portCoverage(pq)
	}
	if q.Inventory != nil {
		s.collectAssets(ctx, d, *q.Inventory)
		status := s.status("system", "identity", "interfaces", "entities", "components", "access_points", "radios")
		s.coverage = append(s.coverage, Coverage{Domain: "inventory", Completion: status, ObservedAt: s.observed})
	}
	if pq.Forwarding {
		rows := s.ports.forwarding.rows
		if rows.Completion == Unverified && !s.ports.forwarding.attempted {
			rows = s.observe(ctx, "learning", false, d.Switching().Forwarding)
		}
		if s.ports.forwarding.attempted {
			s.coverage = append(s.coverage, Coverage{Domain: "learning", Completion: rows.Completion, ObservedAt: rows.ObservedAt})
		}
		s.learning = indexLearning(rows)
	}
	if q.Bindings != nil || q.Endpoints != nil && !q.Endpoints.MACOnly {
		var sources []BindingSource
		read := func(ctx context.Context) (Sample[[]NeighborBinding], error) {
			var rows Sample[[]NeighborBinding]
			var err error
			if q.Bindings != nil && q.Bindings.VRF != "" {
				rows, sources, err = d.engine.VRFBindingSources(ctx, q.Bindings.VRF, nil)
			} else {
				rows, sources, err = d.engine.BindingSources(ctx)
			}
			return rows, err
		}
		s.bindings = indexBindings(s.observe(ctx, "bindings", false, read))
		s.bindings.sources = sources
	}
	if q.Endpoints != nil {
		s.collectEndpoints(ctx, d, ingress)
	}
}

func (s *CollectionSnapshot) observe[T any](ctx context.Context, name string, optional bool, read func(context.Context) (Sample[T], error)) Sample[T] {
	var value Sample[T]
	err := ctx.Err()
	if err == nil {
		value, err = read(ctx)
	}
	switch {
	case optional && value.Completion == Unsupported && (err == nil || model.Only(err, ErrUnsupported)):
		err = nil
	case err == nil && value.Completion != Complete:
		err = ErrIncomplete
	}
	s.coverage = append(s.coverage, Coverage{Domain: name, Completion: value.Completion, ObservedAt: value.ObservedAt, Err: err})
	return value
}

func (s *CollectionSnapshot) portCoverage(q PortQuery) {
	p := &s.ports
	s.coverage = append(s.coverage, Coverage{Domain: "interfaces", Completion: p.primary, ObservedAt: p.observed})
	if q.State {
		s.coverage = append(s.coverage, Coverage{Domain: "state", Completion: p.states.Completion, ObservedAt: p.states.ObservedAt})
	}
	s.addRelation("neighbors", p.neighbors)
	s.addRelation("groups", p.groups)
	s.addRelation("memberships", p.vlans)
	s.addRelation("stack", p.stack)
	s.addRelation("media", p.media)
}

func (s *CollectionSnapshot) addRelation[T any](domain string, r relations[T]) {
	if r.attempted {
		s.coverage = append(s.coverage, Coverage{Domain: domain, Completion: r.rows.Completion, ObservedAt: r.rows.ObservedAt})
	}
}
