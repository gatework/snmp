package snmp

import (
	"context"
	"errors"
	"maps"
	"slices"
	"sync/atomic"
)

// ScopeKind distinguishes contexts that happen to have the same name.
type ScopeKind string

const (
	// VRFScope identifies a routing instance.
	VRFScope ScopeKind = "vrf"
	// VLANScope identifies a switching context.
	VLANScope ScopeKind = "vlan"
	// MSTScope identifies a multiple spanning tree instance.
	MSTScope ScopeKind = "mst"
)

// Feature identifies a business query that may use multiple SNMP contexts.
type Feature string

const (
	// ForwardingFeature selects forwarding database context rules.
	ForwardingFeature Feature = "fdb"
	// SpanningTreeFeature selects per-tree context rules.
	SpanningTreeFeature Feature = "stp"
	// RoutingFeature selects routing instance context rules.
	RoutingFeature Feature = "vrf"
)

// ContextSpec describes the protocol naming rule without granting access.
type ContextSpec struct {
	Scope      Scope
	V3         string
	V2Template string // Credential-free naming rule. Only the provider owns credentials.
}

// ContextKinds determines which context kinds serve this feature. This
// may query the current agent, but it never calls the scope provider.
func (d *Device) ContextKinds(ctx context.Context, f Feature) ([]ScopeKind, error) {
	kinds, err := d.engine.ContextKinds(ctx, string(f))
	if err != nil {
		return nil, err
	}
	out := make([]ScopeKind, len(kinds))
	for i, k := range kinds {
		out[i] = ScopeKind(k)
	}
	return out, nil
}

// Context describes a named protocol context using only the current view.
func (d *Device) Context(ctx context.Context, s Scope) (Field[ContextSpec], error) {
	if !validScope(s) {
		return Field[ContextSpec]{}, ErrMalformed
	}
	spec, err := d.engine.ContextSpec(ctx, string(s.Kind), s.Name)
	out := Field[ContextSpec]{State: spec.State}
	if spec.State == Present {
		out.Value = ContextSpec{Scope: s, V3: spec.Value.V3, V2Template: spec.Value.V2Template}
	}
	return out, err
}

// Scope is a logical selection. It never contains credentials.
type Scope struct {
	Kind ScopeKind
	Name string
}

// ProtocolContext returns the non-secret context identifier used by the
// protocol. A logical VRF name may differ from the corresponding SNMP context.
func (d *Device) ProtocolContext() string { return d.engine.Scope() }

// ScopeBinding describes the authorized reader and its non-secret protocol
// identity. Use the actual v3 ContextName or the v1/v2c ContextID. Never put
// a community in ProtocolContext. Version and ProtocolContext are required.
// Known SDK reader identities must match. The provider vouches for external
// readers and supplies a label for v1/v2c sessions without a ContextID.
type ScopeBinding struct {
	Reader          Reader `json:"-"`
	Version         Version
	ProtocolContext string
}

// String omits the caller-owned reader, which may contain credentials.
func (ScopeBinding) String() string { return "snmp.ScopeBinding{redacted}" }

// GoString omits the caller-owned reader in Go-syntax formatting.
func (b ScopeBinding) GoString() string { return b.String() }

// ContextProvider authorizes spec.Scope for this device and invokes use
// synchronously exactly once. The provider retains ownership of the reader.
// A naming rule in spec is a hint and never constitutes authorization.
type ContextProvider func(ctx context.Context, spec ContextSpec, use func(ScopeBinding) error) error

// WithContextProvider permits explicit additional read contexts on live clients.
func WithContextProvider(p ContextProvider) Option {
	return func(o *options) error {
		if o.offline || p == nil || o.provider != nil {
			return ErrMalformed
		}
		o.provider = p
		return nil
	}
}

// WithReplayScopes binds frozen recordings to the driver's v3 context name
// or, when no naming rule exists, the logical name supplied by the caller.
// Use WithReplayBindings to record an explicit protocol identity instead.
func WithReplayScopes(scopes map[Scope]*Replay) Option {
	snapshot := maps.Clone(scopes)
	return replayProvider(func(spec ContextSpec) ScopeBinding {
		name := spec.V3
		if name == "" {
			name = spec.Scope.Name
		}
		return ScopeBinding{Reader: snapshot[spec.Scope], Version: Version3, ProtocolContext: name}
	})
}

// WithReplayBindings accepts explicit v1/v2c IDs and v3 names for recordings.
// Every binding must contain a non-nil *Replay. Live readers are forbidden.
func WithReplayBindings(bindings map[Scope]ScopeBinding) Option {
	snapshot := maps.Clone(bindings)
	for scope, b := range snapshot {
		if r, ok := b.Reader.(*Replay); !ok || r == nil || !validScope(scope) || !b.valid() {
			return func(*options) error { return ErrMalformed }
		}
	}
	return replayProvider(func(spec ContextSpec) ScopeBinding { return snapshot[spec.Scope] })
}

func replayProvider(binding func(ContextSpec) ScopeBinding) Option {
	return func(o *options) error {
		if !o.offline || o.provider != nil {
			return ErrMalformed
		}
		o.provider = func(_ context.Context, spec ContextSpec, use func(ScopeBinding) error) error {
			b := binding(spec)
			if r, ok := b.Reader.(*Replay); !ok || r == nil {
				return ErrOfflineMiss
			}
			return use(b)
		}
		return nil
	}
}

func validScope(s Scope) bool {
	return validName(s.Name) && (s.Kind == VLANScope || s.Kind == VRFScope || s.Kind == MSTScope)
}

func (b ScopeBinding) valid() bool {
	return validName(b.ProtocolContext) && (b.Version == Version1 || b.Version == Version2c || b.Version == Version3)
}

// InScope borrows a read-only view for the duration of use. Nested scope
// changes are forbidden. A provider cannot suppress a failed observation.
func (d *Device) InScope(ctx context.Context, s Scope, use func(*Device) error) error {
	if use == nil || !validScope(s) {
		return ErrMalformed
	}
	if err := d.engine.CheckOpen(ctx); err != nil {
		return err
	}
	p := d.owner.options.provider
	if p == nil || d.scoped {
		return ErrUnsupported
	}
	ctx = d.engine.Observation(ctx)
	spec, err := d.scopeSpec(ctx, s)
	if err != nil {
		return err
	}
	return d.authorized(ctx, spec, use)
}

// Resolve dynamic mappings in the parent. A scoped agent may not expose the
// default context's mapping tables to the borrowed reader.
func (d *Device) scopeSpec(ctx context.Context, s Scope) (ContextSpec, error) {
	request := ContextSpec{Scope: s}
	spec, err := d.Context(ctx, s)
	if err != nil {
		return request, err
	}
	if spec.State != Present {
		// When the driver has a known dynamic rule, an absent mapping
		// cannot be replaced by a guess based on the logical name.
		var kinds []ScopeKind
		switch s.Kind {
		case VRFScope:
			kinds, err = d.ContextKinds(ctx, RoutingFeature)
		case MSTScope:
			kinds, err = d.ContextKinds(ctx, SpanningTreeFeature)
		case VLANScope:
			// Static rules are returned directly by Context.
		}
		if err != nil {
			return request, err
		}
		if slices.Contains(kinds, s.Kind) {
			return request, ErrMissing
		}
		return request, nil
	}
	if !validName(spec.Value.V3) {
		return request, ErrMalformed
	}
	return spec.Value, nil
}

// A provider callback expires on return. Enforce the single-use contract
// even if an adapter retains the callback or discards a failed query.
func (d *Device) authorized(ctx context.Context, spec ContextSpec, use func(*Device) error) error {
	const (
		open    = 0
		running = 1
		retired = 2
	)
	var state atomic.Uint32
	var duplicate atomic.Bool
	result := make(chan error, 1)
	providerErr := d.owner.options.provider(ctx, spec, func(b ScopeBinding) error {
		if !state.CompareAndSwap(open, running) {
			duplicate.Store(true)
			return ErrMalformed
		}
		// A provider may recover a panic from use. Always signal completion
		// when the callback unwinds, while leaving recovery to the caller.
		err := ErrIncomplete
		defer func() { result <- err }()
		err = d.scopedQuery(ctx, spec, b, use)
		return err
	})
	if state.Swap(retired) == open {
		if providerErr != nil {
			return providerErr
		}
		return ErrUnsupported
	}
	queryErr := <-result
	if duplicate.Load() {
		return errors.Join(ErrMalformed, queryErr, providerErr)
	}
	if queryErr == nil || errors.Is(providerErr, queryErr) {
		return providerErr
	}
	return errors.Join(queryErr, providerErr)
}

func (d *Device) scopedQuery(ctx context.Context, spec ContextSpec, b ScopeBinding, use func(*Device) error) error {
	if err := d.owner.session.CheckOpen(ctx); err != nil {
		return err
	}
	if !b.valid() {
		return ErrMalformed
	}
	if spec.V3 != "" {
		if b.Version == Version3 && spec.V3 != b.ProtocolContext {
			return ErrMalformed
		}
		if b.Version != Version3 && spec.V2Template == "" {
			return ErrUnsupported
		}
	}
	var vrf string
	if spec.Scope.Kind == VRFScope {
		vrf = spec.Scope.Name
	}
	engine, err := d.engine.Scoped(b.Reader, b.Version, b.ProtocolContext, vrf)
	if err != nil {
		return err
	}
	defer engine.Close()
	if err := use((&Device{owner: d.owner, engine: engine, scope: spec.Scope, scoped: true}).withModules()); err != nil {
		return err
	}
	return ctx.Err()
}
