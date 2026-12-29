package snmp

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"

	"github.com/gatework/snmp/internal/mib"
	"github.com/gatework/snmp/internal/schema"
)

// Catalog combines the pinned MIBs with optional isolated extension modules.
type Catalog = schema.Catalog

// MIBObject describes a definition before any instance suffix.
type MIBObject = mib.Object

// MIBIndex is one ordered component of an INDEX clause.
type MIBIndex = mib.Index

// ErrCatalogConflict indicates incompatible names or OIDs.
var ErrCatalogConflict = schema.ErrConflict

// DefaultCatalog uses the MIB definitions embedded in the library.
func DefaultCatalog() Catalog { return Catalog{} }

// ParseExtension reads the JSON array produced by mibgen --extension.
// It rejects duplicate or unknown fields, null values and non-pair ranges.
// Use Catalog.Extend to validate it against the selected directory.
func ParseExtension(data []byte) ([]MIBObject, error) {
	var out []MIBObject
	// The compiler never emits null. In particular, a missing range bound
	// must not silently become zero during numeric decoding.
	nonNull := json.UnmarshalFromFunc(func(d *jsontext.Decoder, _ any) error {
		if d.PeekKind() == 'n' {
			return ErrMalformed
		}
		return errors.ErrUnsupported // Delegate non-null tokens to the normal decoder.
	})
	if err := json.Unmarshal(data, &out, json.RejectUnknownMembers(true), json.WithUnmarshalers(nonNull)); err != nil {
		return nil, errors.Join(ErrMalformed, err)
	}
	return out, nil
}
