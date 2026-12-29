package snmp

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io/fs"
	"slices"

	"github.com/gatework/snmp/internal/driver"
	"github.com/gatework/snmp/internal/mibcompile"
	"github.com/gatework/snmp/internal/model"
	"github.com/gatework/snmp/internal/profile"
)

// LibraryConfig selects local SMI inputs and version 1 JSON read rules.
// The filesystem must include imported dependencies. Sources disambiguates
// duplicate module declarations using paths relative to FS.
type LibraryConfig struct {
	Base    Catalog
	FS      fs.FS
	Modules []string
	Sources map[string]string
	Rules   []byte
}

// Diagnostic identifies an isolated or unresolved MIB declaration.
type Diagnostic = mibcompile.Diagnostic

// Library is an immutable, shareable schema and read-rule snapshot.
// It retains neither the source filesystem nor the caller's rule bytes.
type Library struct {
	catalog     Catalog
	rules       *profile.Rules
	diagnostics []Diagnostic
	version     string
}

// Catalog exposes verified definitions, including the selected local modules.
func (l *Library) Catalog() Catalog { return l.catalog }

// Diagnostics returns a detached copy of the compiler's findings.
func (l *Library) Diagnostics() []Diagnostic { return slices.Clone(l.diagnostics) }

// Version fingerprints the selected MIBs and the exact rule document.
func (l *Library) Version() string { return l.version }

// LoadLibrary compiles explicitly selected modules and validates every read
// rule, including inactive templates. No SNMP transport is opened.
func LoadLibrary(ctx context.Context, cfg LibraryConfig) (*Library, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	l := &Library{catalog: cfg.Base}
	if len(cfg.Modules) != 0 {
		if model.IsNil(cfg.FS) {
			return nil, ErrMalformed
		}
		objects, diagnostics, err := mibcompile.Load(ctx, cfg.FS, cfg.Modules, cfg.Sources)
		if err != nil {
			return nil, err
		}
		l.diagnostics = diagnostics
		l.catalog, err = cfg.Base.WithModules(objects)
		if err != nil {
			return nil, err
		}
	} else if cfg.FS != nil || len(cfg.Sources) > 0 {
		return nil, ErrMalformed
	}
	rules, err := driver.CompileReadRules(cfg.Rules, l.catalog)
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	l.rules = rules
	h := sha256.New()
	h.Write([]byte(l.catalog.Version()))
	h.Write(cfg.Rules)
	l.version = hex.EncodeToString(h.Sum(nil))
	return l, nil
}

// WithLibrary installs an already compiled read snapshot. Mutually exclusive
// with WithCatalog. Model-specific bindings become active on Discover.
func WithLibrary(l *Library) Option {
	return func(o *options) error {
		if l == nil || l.rules == nil || o.explicitCatalog {
			return ErrMalformed
		}
		o.library, o.catalog, o.explicitCatalog = l, l.catalog, true
		return nil
	}
}

// Identity returns the system facts used to build this specific view.
func (d *Device) Identity() Identity { return d.engine.Identity }

// Providers reports explicit domain overrides without changing Profile's
// native device identity. The returned map is independent of the device.
func (d *Device) Providers() map[string]string { return d.engine.ReadProfile.Providers() }
