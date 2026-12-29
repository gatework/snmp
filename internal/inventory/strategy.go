package inventory

import (
	"strings"

	"github.com/gatework/snmp/internal/catalog"
	"github.com/gatework/snmp/internal/model"
)

// A strategy composes the local identity parser, candidate scalars and
// normalization for one driver. Series selection changes only a value copy.
// The registry holds no session, observations or device-specific cache.
type strategy struct {
	vendor, os, model        string
	parse                    func(Provider, *model.Inventory)
	label                    func(string) string
	series                   func(Provider, *strategy)
	product, version, serial []scalar
	manufacturer             string
	mac                      bool
	normalize                func(*model.Inventory)
}

func (p Provider) strategy() strategy {
	s := strategies[p.Driver]
	if s.series != nil {
		s.series(p, &s)
	}
	return s
}

func (s strategy) identity(p Provider) model.Inventory {
	out := model.Inventory{Vendor: s.vendor, OS: s.os}
	if s.model != "" {
		out.Model = present(s.model)
	}
	if s.parse != nil {
		s.parse(p, &out)
	}
	return out
}

func (s strategy) fillModel(oid model.OID, out *model.Inventory) {
	if out.Model.State == model.Invalid || out.Model.Value != "" || oid == "" {
		return
	}
	if !productRegistration(oid) {
		return
	}
	label, ok := catalog.Product(string(oid))
	if !ok {
		return
	}
	if s.label != nil {
		label = s.label(label)
	}
	if label != "" {
		out.Model = present(label)
	}
}

// Some product MIBs also register component, trap and management branches.
// Restrict these namespaces to their product and chassis subtrees before
// consulting the pinned list of unique registrations.
var productBranches = map[string][]string{
	"9":     {"1.", "12.3.1.3."}, // CISCO-PRODUCTS and cevChassis
	"11":    {"2.3.7.11."},
	"2011":  {"2."},                                           // hwProducts
	"2636":  {"1.1.1.1.", "1.1.1.2.", "1.1.1.3."},             // jnxProductLine, Name, Model
	"12356": {"101.", "102.", "103.", "106.", "113.", "120."}, // exclude fnCoreMib
	"25506": {"1.", "11."},                                    // H3C product and OEM registrations
}

func productRegistration(oid model.OID) bool {
	private, ok := strings.CutPrefix(string(oid), "1.3.6.1.4.1.")
	if !ok {
		return false
	}
	enterprise, suffix, ok := strings.Cut(private, ".")
	if !ok {
		return false
	}
	roots, scoped := productBranches[enterprise]
	if !scoped {
		return true
	}
	for _, prefix := range roots {
		if strings.HasPrefix(suffix, prefix) {
			return true
		}
	}
	return false
}
