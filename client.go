package snmp

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"unicode"
	"unicode/utf8"

	"github.com/gosnmp/gosnmp"

	"github.com/gatework/snmp/internal/driver"
	"github.com/gatework/snmp/internal/profile"
)

// Client owns the session lifecycle and publishes immutable device views.
// Do not copy a Client. Concurrent use requires a concurrency-safe Reader.
type Client struct {
	session   *driver.Client
	current   atomic.Pointer[Device]
	exclusive atomic.Bool
	options   options
}

type options struct {
	library         *Library
	explicitCatalog bool
	catalog         Catalog
	provider        ContextProvider
	deviceID        string
	offline         bool
}

// Option configures a client once, before its first observation.
type Option func(*options) error

// WithCatalog selects an immutable directory for this client.
func WithCatalog(c Catalog) Option {
	return func(o *options) error {
		if c.Version() == "" || o.explicitCatalog {
			return ErrMalformed
		}
		o.catalog, o.explicitCatalog = c, true
		return nil
	}
}

// WithDeviceID binds an externally verified, non-secret asset identifier to
// plans and scoped readers. A borrowed SDK reader retains its existing ID.
func WithDeviceID(id string) Option {
	return func(o *options) error {
		if !validName(id) {
			return ErrMalformed
		}
		o.deviceID = id
		return nil
	}
}

func validName(id string) bool {
	return id != "" && len(id) <= 255 && utf8.ValidString(id) && strings.TrimSpace(id) == id && strings.IndexFunc(id, unicode.IsControl) < 0
}

// New borrows a reader for one device. No discovery or network I/O occurs.
func New(reader Reader, opts ...Option) (*Client, error) {
	s, err := driver.New(reader)
	if err != nil {
		return nil, err
	}
	o, err := configure(s.Offline(), opts)
	if err != nil {
		return nil, err
	}
	if o.deviceID == "" {
		o.deviceID = s.DeviceID
	} else if s.DeviceID != "" && s.DeviceID != o.deviceID {
		return nil, ErrMalformed
	}
	return assemble(s, o), nil
}

// Wrap borrows an exclusively available connected GoSNMP session for reading.
func Wrap(session *gosnmp.GoSNMP, maxRows int, opts ...Option) (*Client, error) {
	o, err := configure(false, opts)
	if err != nil {
		return nil, err
	}
	s, err := driver.Wrap(session, maxRows)
	if err != nil {
		return nil, err
	}
	return assemble(s, o), nil
}

// Open connects to one configured target and identifies its platform using
// standard system objects. Device is ready for vendor-aware queries on return.
// Unknown platforms retain generic capabilities. Close the client after use.
func Open(ctx context.Context, cfg Config, opts ...Option) (*Client, error) {
	c, err := Dial(ctx, cfg, opts...)
	if err != nil {
		return nil, err
	}
	if _, err := c.Discover(ctx); err != nil {
		return nil, errors.Join(err, c.Close())
	}
	return c, nil
}

// Dial opens a managed transport without identifying the device. Use Open
// to select vendor implementations immediately. The caller owns the client.
func Dial(ctx context.Context, cfg Config, opts ...Option) (*Client, error) {
	o, err := configure(false, opts)
	if err != nil {
		return nil, err
	}
	s, err := driver.Dial(ctx, cfg)
	if err != nil {
		return nil, err
	}
	return assemble(s, o), nil
}

func configure(offline bool, opts []Option) (options, error) {
	o := options{catalog: DefaultCatalog(), offline: offline}
	for _, apply := range opts {
		if apply == nil {
			return options{}, ErrMalformed
		}
		if err := apply(&o); err != nil {
			return options{}, err
		}
	}
	return o, nil
}

func assemble(s *driver.Client, o options) *Client {
	c := &Client{session: s, options: o}
	s.Directory = o.catalog
	s.DeviceID = c.options.deviceID
	// Runtime read metadata never participates in write resolution.
	s.CatalogVersion = DefaultCatalog().Version()
	c.current.Store(c.view())
	return c
}

// Device returns the most recently published view without I/O.
func (c *Client) Device() *Device { return c.current.Load() }

// Discover reads standard identity and publishes a new view. Previously
// returned devices keep their original read strategies. A failed observation
// publishes a read-only standard view until discovery succeeds again.
func (c *Client) Discover(ctx context.Context, extra ...Evidence) (*Device, error) {
	if len(extra) > 1 {
		return nil, ErrMalformed
	}
	if !c.exclusive.CompareAndSwap(false, true) {
		return nil, ErrChangeConflict
	}
	defer c.exclusive.Store(false)
	var evidence Evidence
	if len(extra) != 0 {
		evidence = extra[0]
	}
	var rules *profile.Rules
	if lib := c.options.library; lib != nil {
		rules = lib.rules
	}
	engine, err := c.session.DiscoverView(ctx, evidence, rules)
	if err != nil {
		fallback := c.view()
		fallback.engine.ReadOnly = true
		c.current.Store(fallback)
		return nil, err
	}
	d := (&Device{owner: c, engine: engine}).withModules()
	c.current.Store(d)
	return d, nil
}

// Reader borrows the current profile-aware read transport.
func (c *Client) Reader() Reader { return c.Device().Reader() }

// Close waits for outstanding I/O and retires all views. A Walk callback
// must return before calling Close on the client that started the walk.
func (c *Client) Close() error {
	if c == nil || c.session == nil {
		return nil
	}
	return c.session.Close()
}

func (c *Client) view() *Device {
	engine := c.session.View()
	return (&Device{owner: c, engine: engine}).withModules()
}
