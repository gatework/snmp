package driver

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"

	"github.com/gatework/snmp/internal/catalog"
	"github.com/gatework/snmp/internal/query"
)

// The table suffix is the join key even where two devices have the same ID.
type componentFields = map[Index]Field[sourceValue]
type componentReader struct {
	client    *Client
	class     string
	cache     map[string]Sample[sourceData]
	available bool
	issue     error
}

func (r *componentReader) read(ctx context.Context, key string) Sample[sourceData] {
	if prev, ok := r.cache[key]; ok {
		return prev
	}
	col, err := r.client.source(ctx, r.class, key)
	if err != nil && !errors.Is(err, ErrUnsupported) && !onlyMissing(err) && r.issue == nil {
		r.issue = fmt.Errorf("%s: %w", key, err)
	}
	if col.Completion != Unsupported {
		r.available = true
	}
	if col.Data.Rows == nil {
		col.Data.Rows = make(componentFields)
	}
	r.cache[key] = col
	return col
}

func (r *componentReader) col(ctx context.Context, key string) componentFields {
	return r.read(ctx, key).Data.Rows
}
func (r *componentReader) scalar(ctx context.Context, key string) Field[sourceValue] {
	return r.read(ctx, key).Data.Scalar
}

func componentOr(f Field[sourceValue], fallback string) string {
	if f.State != Present || f.Value.Text == "" || f.Value.Text == "0" {
		return fallback
	}
	return f.Value.Text
}

func componentOrder(rows componentFields) []Index { return slices.Sorted(maps.Keys(rows)) }

// sourceData keeps typed input and the normalized identifier needed to join
// tables with different wire syntaxes. Only declared inputs are selectable.
type sourceData struct {
	Scalar Field[sourceValue]
	Rows   componentFields
}
type sourceValue struct {
	Raw  Value
	Text string
}

func sourceText(text string) Field[sourceValue] {
	return Field[sourceValue]{State: Present, Value: sourceValue{Text: text}}
}
func decodeSource(b Binding, v Value) (sourceValue, error) {
	f := sourceValue{Raw: v.Clone()}
	switch v.Kind {
	case Octets:
		switch b.Key {
		case "fap_sta_ssid", "fap_vap_ssid":
			// An SSID is an octet string and may contain NUL or invalid UTF-8.
			return f, nil
		case "i_mac":
			addr, err := MAC(v)
			if err != nil {
				return f, err
			}
			f.Text = addr.String()
		default:
			text, err := Text(v)
			if err != nil {
				return f, err
			}
			f.Text = text
		}
	case Address:
		addr, err := IP(v)
		if err != nil {
			return f, err
		}
		f.Text = addr.String()
	case ObjectID:
		f.Text = string(v.OID)
	case Integer, Unsigned:
		if v.Kind == Integer {
			f.Text = strconv.FormatInt(v.Int, 10)
		} else {
			f.Text = strconv.FormatUint(v.Uint, 10)
		}
		for name, n := range b.Enums {
			if strconv.FormatInt(n, 10) == f.Text {
				f.Text = name
				break
			}
		}
	case Missing:
		return f, ErrMissing
	case UnknownKind:
		return f, ErrMalformed
	default:
		return f, ErrMalformed
	}
	return f, nil
}
func (c *Client) source(ctx context.Context, id, key string) (Sample[sourceData], error) {
	b, ok := catalog.LookupIn(id, key, c.Directory)
	if !ok || !b.Readable() {
		return Sample[sourceData]{Completion: Unsupported}, ErrUnsupported
	}
	return c.input(ctx, b)
}
func (c *Client) input(ctx context.Context, b Binding) (Sample[sourceData], error) {
	out := Sample[sourceData]{Completion: Complete, ObservedAt: c.session.SnapshotTime()}
	if b.Column {
		col, err := query.ReadColumn(ctx, c.reader, c.Directory, query.Column[sourceValue]{Symbol: Symbol(b.Symbol), Decode: func(v Value) (sourceValue, error) { return decodeSource(b, v) }})
		out.Completion = col.Completion
		out.ObservedAt = col.ObservedAt
		out.Data.Rows = col.Data
		return out, err
	}
	raw, err := c.reader.Read(ctx, OID(b.OID))
	if onlyMissing(err) || err == nil && raw.Kind == Missing {
		out.Data.Scalar.State = Absent
		return out, nil
	}
	if err == nil {
		value, e := decodeSource(b, raw)
		if e == nil {
			out.Data.Scalar = Field[sourceValue]{State: Present, Value: value}
			return out, nil
		}
		out.Data.Scalar.State = Invalid
		err = e
	}
	out.Completion = Partial
	return out, errors.Join(ErrIncomplete, err)
}
