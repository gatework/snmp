package driver

import "github.com/gatework/snmp/internal/query"

// CheckBusiness validates the selection before the first candidate is read.
// A rule may reference an algorithm with stricter index constraints than its
// declared output type, so validate every such candidate at bind time.
func (c *Client) CheckBusiness(name string, sel query.Selection) error {
	m, ok := c.ReadProfile.Lookup(name)
	if !ok {
		return c.checkNativeSelection(name, sel)
	}
	if err := m.Validate(sel); err != nil {
		return err
	}
	for _, s := range m.Describe().Sources {
		if s.Algorithm != "" {
			if err := c.checkNativeSelection(s.Algorithm, sel); err != nil {
				return err
			}
		}
	}
	return nil
}

func (c *Client) checkNativeSelection(name string, sel query.Selection) error {
	methods, err := c.builtinMethods()
	if err != nil {
		return err
	}
	if m, ok := methods.Lookup(name); ok {
		return m.Validate(sel)
	}
	if _, ok := Algorithms()[name]; !ok {
		return ErrUnsupported
	}
	return checkAlgorithmSelection(name, sel)
}

// Composite domain projections combine multiple index spaces. Only methods
// with a single port or entity identifier support exact row selection.
func checkAlgorithmSelection(name string, sel query.Selection) error {
	if sel == (query.Selection{}) {
		return nil
	}
	if sel.Prefix != "" {
		return ErrMalformed
	}
	switch name {
	case "ports.mau_duplex", "chassis.serial", "access.authenticator_state":
		_, err := ParseIfIndex(sel.Exact)
		return err
	default:
		return ErrMalformed
	}
}
