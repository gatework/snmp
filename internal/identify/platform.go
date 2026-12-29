package identify

import "github.com/gatework/snmp/internal/model"

// Platform is the read strategy and product information inferred at discovery.
// Vendor identifies a platform family (potentially an OEM or software vendor).
// Empty strings and non-present fields denote unresolved information.
type Platform struct {
	Profile
	Vendor, OS     string
	Model, Version model.Field[string]
}
