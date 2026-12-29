package driver

import (
	"context"
	"sync"
	"time"

	"github.com/gatework/snmp/internal/collect"
	"github.com/gatework/snmp/internal/model"
	"github.com/gatework/snmp/internal/profile"
	"github.com/gatework/snmp/internal/protocol"
)

// View shares the session lifetime without copying locks or write authority.
func (c *Client) View() *Client { return c.viewFor(c.Profile(), c.ReadProfile) }

func (c *Client) viewFor(p Profile, rules profile.View) *Client {
	view := &Client{session: c.session, version: c.version, scope: c.scope, boundVRF: c.boundVRF, target: c.target,
		DeviceID: c.DeviceID, CatalogVersion: c.CatalogVersion, Directory: c.Directory}
	view.ReadProfile, view.Identity = rules, c.Identity
	view.Platform, view.ReadOnly = c.Platform, c.ReadOnly
	view.reader = readSession{view.session, &view.Directory}
	view.profile.Store(&p)
	view.Platform.Profile = p
	view.policy = strategyFor(p.Driver, rules, c.Directory)
	view.boundMethods = sync.OnceValues(view.bindNative)
	return view
}

// Scope returns the logical, non-secret management scope.
func (c *Client) Scope() string { return c.scope }

// Scoped creates a read-only, borrowed session within a caller-owned callback.
func (c *Client) Scoped(reader Reader, version Version, scope, vrf string) (*Client, error) {
	if model.IsNil(reader) {
		return nil, ErrMissing
	}
	asset := c.DeviceID
	if supplied, ok := reader.(clientReader); ok {
		source := supplied.client
		if source.version != "" && source.version != version ||
			(source.version == Version3 || source.scope != "") && source.scope != scope ||
			source.boundVRF != "" && source.boundVRF != vrf {
			return nil, ErrMalformed
		}
		if asset == "" {
			asset = source.DeviceID
		} else if source.DeviceID != "" && source.DeviceID != asset {
			return nil, ErrMalformed
		}
	}
	session := c.session.Borrow(reader)
	view := &Client{session: session, version: version, DeviceID: asset}
	view.Directory = c.Directory
	view.scope, view.boundVRF = scope, vrf
	view.ReadProfile, view.Identity = c.ReadProfile, c.Identity
	view.Platform, view.ReadOnly = c.Platform, c.ReadOnly
	view.reader = readSession{view.session, &view.Directory}
	p := c.Profile()
	view.profile.Store(&p)
	view.policy = c.strategyByID(p.Driver)
	view.boundMethods = sync.OnceValues(view.bindNative)
	return view, nil
}

// Begin returns a bounded read-only operation with this view's traversal
// policy and timestamp. It holds no caller context or lifecycle controls.
func (c *Client) Begin(ctx context.Context) *collect.Operation {
	return c.session.Begin(ctx, traversalPolicy(c.active(ctx)))
}

func (r clientReader) CollectionLimits() (requests int, bytes int64) {
	return r.client.session.CollectionLimits()
}

// TargetBudget pins only the counters, allowing discovery and collection
// to bind different operations with different device traversal policies.
func (c *Client) TargetBudget(ctx context.Context) context.Context {
	requests, bytes := c.session.CollectionLimits()
	return protocol.NewCollectionBudget(ctx, requests, bytes)
}

// DirectObservation uses GETNEXT for an unidentified managed agent. Custom
// readers and recordings implement their own traversal.
func (c *Client) DirectObservation(ctx context.Context) context.Context {
	if c.version != "" && !c.Offline() && c.Profile().Rule == "standard" {
		ctx = c.session.WithPolicy(ctx, func(OID) bool { return true })
	}
	return c.Observation(ctx)
}

// Collection starts a bounded observation across all explicitly authorized
// children. Each view has a separate operation and separate sample caches.
func (c *Client) Collection(ctx context.Context) context.Context {
	requests, bytes := c.session.CollectionLimits()
	ctx = protocol.WithCollectionBudget(ctx, requests, bytes)
	return c.Observation(c.session.Collection(ctx))
}

// ObservationTime returns the pinned start time for the current operation.
func (c *Client) ObservationTime(ctx context.Context) time.Time {
	_, op := c.session.Bind(c.operation(ctx))
	return op.SnapshotTime()
}

// Observation shares an operation budget and sample cache between related projections.
func (c *Client) Observation(ctx context.Context) context.Context {
	return c.session.Shared(c.operation(ctx))
}

// CheckOpen checks cancellation and session lifetime before local projections.
func (c *Client) CheckOpen(ctx context.Context) error {
	return c.session.Use(ctx, func() error { return nil })
}

// SnapshotTime returns the sample clock for a derived view.
func (c *Client) SnapshotTime() time.Time { return c.session.SnapshotTime() }
