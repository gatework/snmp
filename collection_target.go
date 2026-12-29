package snmp

import (
	"context"

	"github.com/gatework/snmp/internal/model"
)

func (q CollectionQuery) domains() bool {
	return q.Counters != nil || q.Inventory != nil || q.Ports != nil || q.Learning != nil || q.Bindings != nil || q.Endpoints != nil
}

func (q CollectionQuery) empty() bool {
	return !q.domains() && len(q.Methods) == 0
}

// Named scopes explicitly include the parent and may need a device-specific
// mapping. A plain native query in the current scope needs neither.
func (q CollectionQuery) directOnly() bool {
	if q.domains() || len(q.Scopes) > 0 {
		return false
	}
	for _, m := range q.Methods {
		if !directMethodName(m.Name) {
			return false
		}
	}
	return true
}

// Validate transport-independent structure before dispatching any work.
// Definition and INDEX validity can differ between devices.
func validateCollectionQuery(q CollectionQuery) error {
	if q.Counters != nil {
		for _, id := range q.Counters.Interfaces {
			if id == 0 || id > 2147483647 {
				return ErrMalformed
			}
		}
	}
	requested := make(map[MethodQuery]bool, len(q.Methods))
	for _, m := range q.Methods {
		if requested[m] || !validMethodQuery(m) {
			return ErrMalformed
		}
		requested[m] = true
	}
	seen := make(map[Scope]bool, len(q.Scopes))
	for _, scope := range q.Scopes {
		if seen[scope] || !validScope(scope) {
			return ErrMalformed
		}
		seen[scope] = true
	}
	return nil
}

// The batch owns a fresh client. Discovery failures on this path cannot
// switch a transport or expand the set of allowed native objects.
func (c *Client) collectTarget(ctx context.Context, q CollectionQuery) (*CollectionSnapshot, error) {
	ctx = c.session.TargetBudget(ctx)
	if q.directOnly() {
		return c.Device().collect(ctx, q, nil)
	}
	view, err := c.Discover(ctx)
	if err == nil {
		return view.collect(ctx, q, nil)
	}
	if model.OnlyMissing(err) && ctx.Err() == nil {
		return c.Device().collect(ctx, q, err)
	}
	return c.Device().blockedTarget(ctx, q, err), err
}

func (d *Device) blockedTarget(ctx context.Context, q CollectionQuery, err error) *CollectionSnapshot {
	s := d.newCollectionSnapshot()
	s.blockDomains(q, err)
	s.collectMethods(ctx, d, q.Methods, MethodIdentity, err)
	for _, scope := range q.Scopes {
		s.scopes = append(s.scopes, d.blockedScope(ctx, q, scope, MethodIdentity, err))
		s.coverage = append(s.coverage, Coverage{Domain: "scope", Scope: scope, Err: err})
	}
	return s
}

func (d *Device) blockedScope(ctx context.Context, q CollectionQuery, scope Scope, stage MethodStage, err error) *CollectionSnapshot {
	s := &CollectionSnapshot{device: d.engine.DeviceID, scope: scope, coverage: []Coverage{{Domain: "scope", Scope: scope, Err: err}}}
	s.collectMethods(ctx, d, q.Methods, stage, err)
	return s
}

func (s *CollectionSnapshot) blockDomains(q CollectionQuery, err error) {
	s.coverage = append(s.coverage, Coverage{Domain: "identity", Scope: s.scope, Err: err})
	for _, domain := range []struct {
		name      string
		requested bool
	}{
		{"counters", q.Counters != nil}, {"inventory", q.Inventory != nil}, {"ports", q.Ports != nil}, {"learning", q.Learning != nil},
		{"bindings", q.Bindings != nil}, {"endpoints", q.Endpoints != nil},
	} {
		if domain.requested {
			s.coverage = append(s.coverage, Coverage{Scope: s.scope, Domain: domain.name, Err: err})
		}
	}
}
