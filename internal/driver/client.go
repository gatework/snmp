package driver

import (
	"context"
	"sync/atomic"
	"time"

	"github.com/gatework/snmp/internal/collect"
	"github.com/gatework/snmp/internal/identify"
	"github.com/gatework/snmp/internal/model"
	"github.com/gatework/snmp/internal/profile"
	"github.com/gatework/snmp/internal/schema"
)

// ErrClosed indicates a call after Client.Close.
var ErrClosed = collect.ErrClosed

// Client is bound to a single managed device and management context.
// The root Client serializes discovery with change decisions. Reads may
// overlap if the supplied Reader supports concurrency.
type Client struct {
	Identity       Identity
	Platform       identify.Platform
	ReadOnly       bool // read inference did not establish a matching native change strategy
	ReadProfile    profile.View
	DeviceID       string
	CatalogVersion string
	Directory      schema.Catalog
	reader         Reader
	session        *collect.Session
	closeFn        func() error
	writer         interface {
		Set(ctx context.Context, bindings []VarBind) error
	}
	discoveredOID OID // owner only, serialized with change decisions by the root client
	target        string
	version       Version // empty for external readers without a known transport
	scope         string
	boundVRF      string // logical owner authorized by the parent context
	profile       atomic.Pointer[Profile]
	policy        *networkStrategy
	boundMethods  func() (profile.View, error)
}

// New borrows a reader without taking ownership of its connection.
func New(r Reader) (*Client, error) {
	if model.IsNil(r) {
		return nil, ErrMissing
	}
	s := collect.New(r)
	c := &Client{session: s}
	c.reader = readSession{s, &c.Directory}
	// Reborrowing a reader must not erase its known transport or asset
	// identity. Never copy connection ownership or write capability.
	if source, ok := r.(clientReader); ok {
		parent := source.client
		c.version, c.scope = parent.version, parent.scope
		c.DeviceID, c.boundVRF = parent.DeviceID, parent.boundVRF
	}
	return c, nil
}

// Reader borrows this client's read-only transport for Get and ReadColumn.
// Its lifetime ends when Close retires the client.
func (c *Client) Reader() Reader {
	if c == nil || c.reader == nil {
		return nil
	}
	return clientReader{c}
}

// The view applies the active profile even if it was borrowed before Discover.
// Never expose the session's lifetime controls through an interface assertion.
type clientReader struct{ client *Client }

func (r clientReader) Read(ctx context.Context, oid OID) (Value, error) {
	return r.client.reader.Read(r.client.operation(ctx), oid)
}

func (r clientReader) Walk(ctx context.Context, root OID, yield func(Index, Value) error) (Observation, error) {
	return r.client.reader.Walk(r.client.operation(ctx), root, yield)
}

func (r clientReader) WalkNext(ctx context.Context, root OID, yield func(Index, Value) error) (Observation, error) {
	ctx, op := r.Bind(ctx)
	return op.WalkNext(ctx, root, yield)
}

func (r clientReader) Offline() bool { return r.client.Offline() }

func (r clientReader) SnapshotTime() time.Time { return r.client.session.SnapshotTime() }

func (r clientReader) WithBudget(ctx context.Context) context.Context {
	return r.client.session.Budget(ctx)
}

// BindRead gives a borrowing operation a fresh, read-only source. Reusing
// its transport never transfers close or change authority.
func (r clientReader) BindRead(ctx context.Context) Reader {
	return r.client.session.Begin(ctx, traversalPolicy(r.client.active(ctx)))
}

func (r clientReader) Bind(ctx context.Context) (context.Context, *collect.Operation) {
	return r.client.session.Bind(r.client.operation(ctx))
}

// Offline preserves replay confinement when reborrowing client readers.
func (c *Client) Offline() bool { return c.session.Offline() }

// Close waits for in-flight I/O and closes only the connection owned by Dial.
func (c *Client) Close() error {
	if c == nil || c.session == nil {
		return nil
	}
	return c.session.Close(c.closeFn)
}

// Identity is the minimal set of identification inputs.
type Identity = identify.Identity

// Profile identifies the matched driver and rule, independent of feature support.
type Profile = identify.Profile

// Evidence provides additional previously observed facts.
type Evidence = identify.Evidence

// Match classifies an identity without contacting a device.
func Match(in Identity) (Profile, error) { return identify.Match(in) }

// MatchWith classifies an identity using extra observations.
func MatchWith(in Identity, evidence Evidence) (Profile, error) {
	return identify.MatchWith(in, evidence)
}

// Discover enables verified profile-specific behavior for this client.
// An unsuccessful discovery returns to the standard profile.
func (c *Client) Discover(ctx context.Context, extra ...Evidence) (Profile, error) {
	if len(extra) > 1 {
		return Profile{}, ErrMalformed
	}
	var evidence Evidence
	if len(extra) > 0 {
		evidence = extra[0]
	}
	id, err := c.readIdentity(ctx)
	if err != nil {
		c.profile.Store(nil)
		return Profile{}, err
	}
	p, err := MatchWith(id, evidence)
	if err != nil {
		c.profile.Store(nil)
		return Profile{}, err
	}
	c.profile.Store(&p)
	return p, nil
}

// Profile returns the active profile or the standard view before Discover.
func (c *Client) Profile() Profile {
	if p := c.profile.Load(); p != nil {
		return *p
	}
	return Profile{Driver: "standard", Rule: "standard"}
}

type observationProfile struct{ client *Client }

func (c *Client) active(ctx context.Context) Profile {
	if p, ok := ctx.Value(observationProfile{c}).(Profile); ok {
		return p
	}
	return c.Profile()
}

func (c *Client) operation(ctx context.Context) context.Context {
	if c.session == nil {
		return ctx
	}
	p, ok := ctx.Value(observationProfile{c}).(Profile)
	if !ok {
		p = c.Profile()
		ctx = context.WithValue(ctx, observationProfile{c}, p)
	}
	return c.session.WithPolicy(ctx, traversalPolicy(p))
}

// The C1900 requires GETNEXT globally. The same restriction applies only to
// the two Cisco overlay columns for other devices, even on direct OID reads.
func traversalPolicy(p Profile) collect.Policy {
	if p.Driver == "layer2.c1900" {
		return func(OID) bool { return true }
	}
	return func(root OID) bool {
		return root == "1.3.6.1.4.1.9.9.820.1.1.2.1.4" || root == "1.3.6.1.4.1.9.9.820.1.1.2.1.8"
	}
}
