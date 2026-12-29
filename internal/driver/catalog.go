package driver

import (
	"github.com/gatework/snmp/internal/catalog"
)

// Binding describes a read source with its verified SMI metadata.
type Binding = catalog.Binding

func (c *Client) lookupBinding(driver, key string) (Binding, bool) {
	return catalog.LookupIn(driver, key, c.Directory)
}
