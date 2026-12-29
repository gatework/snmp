package driver

import "context"

// Provider selects a read implementation for one domain only.
func (c *Client) Provider(ctx context.Context, domain string) string {
	return c.ReadProfile.Provider(domain, c.active(ctx).Driver)
}

// TrustedAttachmentSources excludes externally substituted identity and
// interface associations from authoritative endpoint confirmation.
func (c *Client) TrustedAttachmentSources() bool {
	if c.Profile().Rule == "conflict" {
		return false
	}
	for _, domain := range []string{"ports", "switching", "routing", "wireless", "topology", "access"} {
		id := c.Profile().Driver
		if c.ReadProfile.Provider(domain, id) != id {
			return false
		}
	}
	for _, name := range []string{"ports.name", "ports.alias", "system.description", "system.object_id"} {
		if _, ok := c.ReadProfile.Lookup(name); ok {
			return false
		}
	}
	return true
}
