package query

import (
	"context"
	"fmt"

	"github.com/gatework/snmp/internal/mib"
	"github.com/gatework/snmp/internal/model"
	"github.com/gatework/snmp/internal/protocol"
	"github.com/gatework/snmp/internal/schema"
)

// Selection restricts a column by canonical INDEX arcs. Exact and Prefix are
// mutually exclusive. Their zero values request a scalar or a full column.
type Selection struct {
	Exact, Prefix model.Index
}

// ReadInstance checks a complete column key and decodes just that instance.
// The decoder and wire checks are the same as for a typed column walk.
func (sel Selection) ReadInstance[T any](ctx context.Context, r model.Reader, dir schema.Catalog, spec Column[T]) (model.Field[T], error) {
	if sel.Exact == "" {
		return model.Field[T]{}, model.ErrMalformed
	}
	b, err := bindLeaf(dir, spec.Symbol, sel)
	if err != nil {
		return model.Field[T]{}, err
	}
	return Instance{OID: b.root, Type: b.object.Type}.Read(ctx, r, spec.Decode)
}

type leaf struct {
	symbol    model.Symbol
	object    mib.Object
	wire      protocol.WireType
	enums     map[int64]bool
	root      model.OID
	check     func(model.Index) error
	selection Selection
}

// CheckLeaf validates a method and selection locally, without consulting the
// transport. Classification is based on the module's own SMI declaration.
func CheckLeaf(dir schema.Catalog, s model.Symbol, sel Selection) error {
	_, err := bindLeaf(dir, s, sel)
	return err
}

func bindLeaf(dir schema.Catalog, s model.Symbol, sel Selection) (leaf, error) {
	o, ok := dir.Lookup(s)
	if !ok || !schema.Readable(o) {
		return leaf{}, fmt.Errorf("%s: %w", s, model.ErrUnsupported)
	}
	wire, ok := protocol.LookupWireType(o.Type)
	if !ok {
		return leaf{}, fmt.Errorf("%s: SMI type %s: %w", s, o.Type, model.ErrUnsupported)
	}
	root, check, err := resolveObject(dir, s, o.Column)
	if err != nil {
		return leaf{}, err
	}
	switch {
	case !o.Column && sel != (Selection{}), sel.Exact != "" && sel.Prefix != "":
		return leaf{}, fmt.Errorf("%s: invalid selection: %w", s, model.ErrMalformed)
	case sel.Exact != "":
		if err := check(sel.Exact); err != nil {
			return leaf{}, fmt.Errorf("%s: %w", s, err)
		}
		root += "." + model.OID(sel.Exact)
	case sel.Prefix != "":
		if !dir.ValidPrefix(s, sel.Prefix) {
			return leaf{}, fmt.Errorf("%s: invalid INDEX prefix: %w", s, model.ErrMalformed)
		}
		root += "." + model.OID(sel.Prefix)
	}
	b := leaf{symbol: s, object: o, wire: wire, root: root, check: check, selection: sel}
	// BITS also has labels, but their numbers are bit positions.
	if wire.Kind() == model.Integer && len(o.Enums) != 0 {
		b.enums = make(map[int64]bool, len(o.Enums))
		for _, n := range o.Enums {
			b.enums[n] = true
		}
	}
	return b, nil
}

// LeafKind returns the native kind for an SMI primitive, or UnknownKind
// when this build cannot decode the primitive.
func LeafKind(smiType string) model.Kind {
	typ, _ := protocol.LookupWireType(smiType)
	return typ.Kind()
}
