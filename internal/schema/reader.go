package schema

import "github.com/gatework/snmp/internal/model"

// ForReader returns the read directory carried by a managed device view.
// Plain readers supplied outside a device use the embedded directory.
func ForReader(r model.Reader) Catalog {
	if bound, ok := r.(interface{ ReadCatalog() Catalog }); ok {
		return bound.ReadCatalog()
	}
	return Catalog{}
}
