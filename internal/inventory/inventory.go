package inventory

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"unicode/utf8"

	"github.com/gatework/snmp/internal/catalog"
	"github.com/gatework/snmp/internal/model"
	"github.com/gatework/snmp/internal/schema"
)

// Provider holds the identity to which a device's inventory strategy is bound.
type Provider struct {
	Driver      string
	Description string
	ObjectID    model.OID
}

// Identity projects the selected driver's local product facts without I/O.
// It only uses system evidence and the pinned product registrations. A
// vendor may identify the software supplier on a white-label appliance.
func (p Provider) Identity() model.Inventory {
	p.ObjectID, _ = model.ParseOID(string(p.ObjectID))
	s := p.strategy()
	out := s.identity(p)
	s.fillModel(p.ObjectID, &out)
	return out
}

// Inventory supplements system evidence with this device's selected scalars.
// A malformed private model must not be silently replaced by an OID label.
func (p Provider) Inventory(ctx context.Context, r model.Reader) (model.Inventory, error) {
	p.ObjectID, _ = model.ParseOID(string(p.ObjectID))
	s := p.strategy()
	out := s.identity(p)
	var issues []error
	for _, field := range []struct {
		sources []scalar
		dst     *model.Field[string]
	}{
		{s.product, &out.Model}, {s.version, &out.Version}, {s.serial, &out.SerialCandidate},
	} {
		if err := p.firstText(ctx, r, field.sources, field.dst); err != nil {
			issues = append(issues, err)
		}
	}
	if s.manufacturer != "" {
		var manufacturer model.Field[string]
		if err := p.firstText(ctx, r, text(s.manufacturer), &manufacturer); err != nil {
			issues = append(issues, err)
		} else if manufacturer.State == model.Present {
			out.Vendor = manufacturer.Value
		}
	}
	if s.mac {
		if err := p.readMAC(ctx, r, &out); err != nil {
			issues = append(issues, err)
		}
	}
	if s.normalize != nil {
		s.normalize(&out)
	}
	s.fillModel(p.ObjectID, &out)
	return out, errors.Join(issues...)
}

func (p Provider) readMAC(ctx context.Context, r model.Reader, out *model.Inventory) error {
	v, _, err := p.read(ctx, r, "mac")
	switch {
	case model.OnlyMissing(err):
		out.MAC.State = model.Absent
	case err != nil:
		return err
	case v.Kind != model.Octets || len(v.Bytes) != 6:
		out.MAC.State = model.Invalid
		return model.ErrMalformed
	default:
		out.MAC = model.Field[net.HardwareAddr]{Value: net.HardwareAddr(v.Clone().Bytes), State: model.Present}
	}
	return nil
}

// Each candidate uses its own syntax. For instance, a Dell OS10 product
// number and an older PowerConnect string describe the same business field.
type scalar struct {
	key    string
	decode func(catalog.Binding, model.Value) (string, error)
}

func text(keys ...string) []scalar {
	inputs := make([]scalar, len(keys))
	for i, key := range keys {
		inputs[i] = scalar{key, decodeText}
	}
	return inputs
}

func decodeText(_ catalog.Binding, v model.Value) (string, error) {
	if v.Kind != model.Octets || !utf8.Valid(v.Bytes) {
		return "", model.ErrMalformed
	}
	return strings.TrimSpace(strings.Trim(string(v.Bytes), "\x00")), nil
}

// firstText falls back only on confirmed absence, including empty strings.
func (p Provider) firstText(ctx context.Context, r model.Reader, sources []scalar, out *model.Field[string]) error {
	for _, source := range sources {
		v, b, err := p.read(ctx, r, source.key)
		if err != nil && !model.OnlyMissing(err) {
			return fmt.Errorf("%s: %w", source.key, err)
		}
		if err == nil {
			value, err := source.decode(b, v)
			if err != nil {
				if out.State != model.Present {
					*out = model.Field[string]{State: model.Invalid}
				}
				return fmt.Errorf("%s: %w", source.key, err)
			}
			if value != "" {
				*out = present(value)
				return nil
			}
		}
		if out.State == model.Unknown {
			out.State = model.Absent
		}
	}
	return nil
}

func (p Provider) read(ctx context.Context, r model.Reader, key string) (model.Value, catalog.Binding, error) {
	b, ok := catalog.LookupIn(p.Driver, key, schema.ForReader(r))
	if !ok || b.Column || !b.Readable() {
		return model.Value{}, b, model.ErrUnsupported
	}
	v, err := r.Read(ctx, model.OID(b.OID))
	return v, b, err
}

func present(text string) model.Field[string] {
	return model.Field[string]{State: model.Present, Value: text}
}
