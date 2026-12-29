package profile

import (
	"fmt"
	"maps"
	"slices"

	"github.com/gatework/snmp/internal/model"
	"github.com/gatework/snmp/internal/schema"
)

// Provider selects a native algorithm family for a read-only domain.
// Missing selections retain that domain's existing device-specific strategy.
func (v View) Provider(domain, fallback string) string {
	if driver, ok := v.providers[domain]; ok {
		return driver
	}
	return fallback
}

// Providers returns a detached copy of all explicit domain overrides.
func (v View) Providers() map[string]string { return maps.Clone(v.providers) }

func (c *compiler) providers(d definition, v *View) error {
	for _, domain := range slices.Sorted(maps.Keys(d.Providers)) {
		switch domain {
		case "inventory", "chassis", "ports", "switching", "routing", "wireless", "topology", "access", "services", "power":
		default:
			return fmt.Errorf("unknown read domain %q: %w", domain, model.ErrMalformed)
		}
		name := d.Providers[domain]
		if !slices.Contains(c.drivers, name) {
			return fmt.Errorf("unknown %s provider %q: %w", domain, name, model.ErrUnsupported)
		}
		v.providers[domain] = name
	}
	return nil
}

func (v View) inheritProviders(d definition, base View) error {
	for _, domain := range slices.Sorted(maps.Keys(base.providers)) {
		if _, overridden := d.Providers[domain]; overridden {
			continue
		}
		name := base.providers[domain]
		if prev, ok := v.providers[domain]; ok && prev != name {
			return fmt.Errorf("ambiguous inherited provider %q: %w", domain, schema.ErrConflict)
		}
		v.providers[domain] = name
	}
	return nil
}

func (l layer) checkProviders(other layer) error {
	for _, domain := range slices.Sorted(maps.Keys(l.providers)) {
		if name, ok := other.providers[domain]; ok && name != l.providers[domain] {
			return fmt.Errorf("%s provider in rules %q and %q: %w", domain, l.id, other.id, schema.ErrConflict)
		}
	}
	return nil
}
