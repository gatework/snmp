package profile

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/gatework/snmp/internal/identify"
	"github.com/gatework/snmp/internal/model"
	"github.com/gatework/snmp/internal/schema"
)

var (
	identifier = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_.-]*$`)
	methodName = regexp.MustCompile(`^[a-z][a-zA-Z0-9_-]*(\.[a-z][a-zA-Z0-9_-]*)+$`)
)

type predicate struct {
	Vendor      string `json:"vendor"`
	Model       string `json:"model"`
	Driver      string `json:"driver"`
	ObjectID    string `json:"objectID"`
	Description string `json:"description"`
	Version     string `json:"version"`
	Services    uint8  `json:"services"`
}

type matcher struct {
	driver, vendor                string
	prefix                        string
	description, version, product *regexp.Regexp
	services                      uint8
}

func matchesField(rx *regexp.Regexp, f model.Field[string]) bool {
	return rx == nil || f.State == model.Present && f.Value != "" && rx.MatchString(f.Value)
}

func (m matcher) test(p identify.Platform, id identify.Identity) bool {
	oid := strings.TrimPrefix(string(id.ObjectID), ".")
	return (m.driver == "" || p.Driver == m.driver) && hasPrefix(oid, m.prefix) &&
		(m.vendor == "" || strings.EqualFold(m.vendor, p.Vendor)) &&
		matchesField(m.product, p.Model) && matchesField(m.version, p.Version) &&
		(m.description == nil || id.Description != "" && m.description.MatchString(id.Description)) &&
		id.Services&m.services == m.services
}

func hasPrefix(oid, prefix string) bool {
	return prefix == "" || oid == prefix || strings.HasPrefix(oid, prefix+".")
}

func (p predicate) defaultLayer() string {
	switch {
	case p.Version != "":
		return "firmware"
	case p.Description != "" || p.Model != "":
		return "model"
	case p.Driver != "":
		return "series"
	case p.ObjectID != "" || p.Vendor != "":
		return "vendor"
	default:
		return "standard"
	}
}

func compileLayer(d definition, view View) (layer, error) {
	p := *d.Match
	if d.Layer == "" {
		d.Layer = p.defaultLayer()
	}
	order, ok := map[string]int{"standard": 0, "vendor": 1, "series": 2, "model": 3, "firmware": 4}[d.Layer]
	if !ok || p.Services > 127 || p.Driver != "" && !identifier.MatchString(p.Driver) {
		return layer{}, fmt.Errorf("invalid selection constraints: %w", model.ErrMalformed)
	}
	if strings.TrimSpace(p.Vendor) != p.Vendor {
		return layer{}, fmt.Errorf("invalid vendor: %w", model.ErrMalformed)
	}
	m := matcher{driver: p.Driver, vendor: p.Vendor, services: p.Services}
	if p.ObjectID != "" {
		oid, err := model.ParseOID(p.ObjectID)
		if err != nil {
			return layer{}, fmt.Errorf("objectID: %w", err)
		}
		m.prefix = string(oid)
	}
	var err error
	if p.Model != "" {
		m.product, err = regexp.Compile(p.Model)
		if err != nil {
			return layer{}, fmt.Errorf("model: %w: %w", model.ErrMalformed, err)
		}
	}
	if p.Description != "" {
		m.description, err = regexp.Compile(p.Description)
		if err != nil {
			return layer{}, fmt.Errorf("description: %w: %w", model.ErrMalformed, err)
		}
	}
	if p.Version != "" {
		m.version, err = regexp.Compile(p.Version)
		if err != nil {
			return layer{}, fmt.Errorf("version: %w: %w", model.ErrMalformed, err)
		}
	}
	return layer{id: d.ID, order: order, priority: d.Priority, match: m, View: view}, nil
}

// Treat regular expressions as potentially overlapping. Operators can
// disambiguate by assigning distinct priorities within a layer.
func checkConflicts(layers []layer) error {
	for i, l := range layers {
		for _, prev := range layers[i+1:] {
			if prev.order != l.order || prev.priority != l.priority {
				break
			}
			a, b := l.match, prev.match
			if a.driver != "" && b.driver != "" && a.driver != b.driver {
				continue
			}
			if a.vendor != "" && b.vendor != "" && !strings.EqualFold(a.vendor, b.vendor) {
				continue
			}
			if !hasPrefix(a.prefix, b.prefix) && !hasPrefix(b.prefix, a.prefix) {
				continue
			}
			if err := l.checkProviders(prev); err != nil {
				return err
			}
			for _, name := range l.Names() {
				if _, ok := prev.methods[name]; ok {
					return fmt.Errorf("method %q in rules %q and %q: %w", name, l.id, prev.id, schema.ErrConflict)
				}
			}
		}
	}
	return nil
}
