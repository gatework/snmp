package driver

import (
	"github.com/gatework/snmp/internal/catalog"
	"github.com/gatework/snmp/internal/schema"
)

var standard schema.Catalog

func lookupBinding(driver, key string) (Binding, bool) { return catalog.Lookup(driver, key) }
