package driver

import (
	"github.com/gatework/snmp/internal/catalog"
	"github.com/gatework/snmp/internal/schema"
)

const (
	fortiAPClass  = "layer2.fortiap"
	maipuClass    = "layer3.maipu"
	aerohiveClass = "layer2.aerohive"
)

func supplementBindings(class string, names []string, dir schema.Catalog) (map[string]Binding, bool) {
	bindings := make(map[string]Binding, len(names))
	for _, name := range names {
		b, ok := catalog.LookupIn(class, name, dir)
		if !ok || !b.Readable() {
			return nil, false
		}
		bindings[name] = b
	}
	return bindings, true
}
