// Package model defines the value and transport contracts shared by adapters.
package model

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Sentinel errors classify failed observations and invalid input.
var (
	ErrUnsupported    = errors.New("unsupported data")
	ErrNoSuchObject   = fmt.Errorf("noSuchObject: %w", ErrUnsupported)
	ErrReadRestricted = errors.New("read requires additional access")
	ErrInvalidOID     = errors.New("invalid OID")
	ErrMissing        = errors.New("missing data")
	ErrOfflineMiss    = errors.New("offline recording does not cover requested data")
	ErrMalformed      = errors.New("malformed value")
	ErrIncomplete     = errors.New("incomplete table")
)

// OnlyMissing reports an explicit absence with no simultaneous read failure.
func OnlyMissing(err error) bool { return Only(err, ErrMissing) }

// Only reports whether every branch of an error tree matches target.
// errors.Is alone also matches errors.Join(ErrMissing, context.Canceled).
func Only(err, target error) bool {
	if !errors.Is(err, target) || target == nil {
		return false
	}
	type joined interface {
		error
		Unwrap() []error
	}
	group, ok := errors.AsType[joined](err)
	if !ok {
		return true
	}
	causes := group.Unwrap()
	for _, cause := range causes {
		if !Only(cause, target) {
			return false
		}
	}
	return len(causes) > 0
}

// OID is a canonical dotted object identifier without a leading dot.
type OID string

// MaxArcs includes both the object root and any instance suffix.
const MaxArcs = 128

// ParseOID returns canonical dotted decimal arcs, without a leading dot.
// The normal wire representation needs no copies or decimal formatting.
func ParseOID(s string) (OID, error) {
	if len(s) > MaxArcs*11 {
		return "", ErrInvalidOID
	}
	s = strings.TrimPrefix(s, ".")
	count := 0
	var first uint64
	var padded bool
	for arc := range strings.SplitSeq(s, ".") {
		count++
		n, err := strconv.ParseUint(arc, 10, 32)
		if err != nil || count > MaxArcs {
			return "", ErrInvalidOID
		}
		switch count {
		case 1:
			if n > 2 {
				return "", ErrInvalidOID
			}
			first = n
		case 2:
			if first < 2 && n > 39 {
				return "", ErrInvalidOID
			}
		}
		if len(arc) > 1 && arc[0] == '0' {
			padded = true
		}
	}
	if count < 2 {
		return "", ErrInvalidOID
	}
	if padded {
		parts := strings.Split(s, ".")
		for i, part := range parts {
			for len(part) > 1 && part[0] == '0' {
				part = part[1:]
			}
			parts[i] = part
		}
		s = strings.Join(parts, ".")
	}
	return OID(s), nil
}

// Index is a numeric instance suffix relative to a column.
type Index string

// ValidIndex accepts only canonical unsigned decimal suffixes that fit
// in the arcs left after the column identifier.
func ValidIndex(index Index, remaining int) bool {
	return scanIndex(nil, index, remaining) > 0
}

// DecodeIndex fills dst with canonical suffix arcs. A zero count means
// the suffix is invalid or exceeds the available space. Discard dst then.
func DecodeIndex(dst []uint32, index Index) int {
	return scanIndex(dst, index, len(dst))
}

func scanIndex(dst []uint32, index Index, limit int) int {
	limit = min(limit, MaxArcs)
	if len(index) == 0 || len(index) > MaxArcs*11 {
		return 0
	}
	n := 0
	for arc := range strings.SplitSeq(string(index), ".") {
		if n >= limit || len(arc) == 0 || len(arc) > 10 || len(arc) > 1 && arc[0] == '0' {
			return 0
		}
		value, err := strconv.ParseUint(arc, 10, 32)
		if err != nil {
			return 0
		}
		if dst != nil {
			dst[n] = uint32(value)
		}
		n++
	}
	return n
}

// IndexUnder extracts an instance only when it is strictly below the given root.
func (o OID) IndexUnder(root OID) (Index, error) {
	o, e := ParseOID(string(o))
	if e != nil {
		return "", e
	}
	root, e = ParseOID(string(root))
	if e != nil {
		return "", e
	}
	prefix := string(root) + "."
	if !strings.HasPrefix(string(o), prefix) {
		return "", ErrInvalidOID
	}
	return Index(strings.TrimPrefix(string(o), prefix)), nil
}

// State distinguishes a real zero from absent, invalid or unobserved data.
type State uint8

// Field states.
const (
	Unknown State = iota
	Present
	Absent
	Invalid
)

// Field associates a typed value with its observation state.
type Field[T any] struct {
	Value T
	State State
}

// Completion describes coverage of the requested scope independently of each cell.
type Completion uint8

// Completion levels.
const (
	Unverified Completion = iota
	Complete
	Partial
	Unsupported
)

// Sample records data, scope completion and the observation timestamp.
type Sample[T any] struct {
	Data       T
	Completion Completion
	ObservedAt time.Time
}

// Kind identifies the representation of an SNMP value after protocol decoding.
type Kind uint8

// Storage kinds.
const (
	UnknownKind Kind = iota
	Integer
	Unsigned
	Octets
	ObjectID
	Missing
	Address
)

// Value holds a protocol-decoded value with its original BER tag.
type Value struct {
	Kind    Kind
	BERType uint8
	Int     int64
	Uint    uint64
	Bytes   []byte
	OID     OID
}

// Clone returns a value with an independent byte slice.
func (v Value) Clone() Value {
	v.Bytes = append([]byte(nil), v.Bytes...)
	return v
}

// VarBind associates a full instance identifier with one observation.
type VarBind struct {
	OID   OID
	Value Value
}

// Symbol names a MIB object, normally qualified by its module.
type Symbol string

// Object associates a symbol with a complete scalar instance or a column root.
type Object struct {
	Symbol Symbol
	OID    OID
}

// Registry is an immutable symbol directory.
type Registry struct{ bySymbol map[Symbol]OID }

// NewRegistry normalizes identifiers and rejects missing or duplicate symbols.
func NewRegistry(objects ...Object) (Registry, error) {
	r := Registry{bySymbol: make(map[Symbol]OID, len(objects))}
	for _, o := range objects {
		if o.Symbol == "" {
			return Registry{}, ErrMissing
		}
		oid, err := ParseOID(string(o.OID))
		if err != nil {
			return Registry{}, err
		}
		if _, ok := r.bySymbol[o.Symbol]; ok {
			return Registry{}, fmt.Errorf("duplicate symbol %q", o.Symbol)
		}
		r.bySymbol[o.Symbol] = oid
	}
	return r, nil
}

// Resolve returns the registered numeric identifier for a symbol.
func (r Registry) Resolve(s Symbol) (OID, error) {
	o, ok := r.bySymbol[s]
	if !ok {
		return "", fmt.Errorf("%w: symbol %s", ErrMissing, s)
	}
	return o, nil
}

// Reader is tied to a single device and management context. Walk yields canonical
// instance suffixes, never full OIDs. Implementations propagate consumer errors.
type Reader interface { //nolint:iface // Shared contract used by protocol, replay and changes.
	Read(ctx context.Context, oid OID) (Value, error)
	Walk(ctx context.Context, root OID, yield func(Index, Value) error) (Observation, error)
}

// Observation records the coverage and time of a single walk.
type Observation struct {
	Completion Completion
	ObservedAt time.Time
}

// CompareArcs orders two canonical decimal OIDs or instance suffixes by arc.
// Values returned by ParseOID and Reader.Walk already meet this requirement.
func CompareArcs(x, y string) int {
	for x != "" && y != "" {
		a, left, _ := strings.Cut(x, ".")
		b, right, _ := strings.Cut(y, ".")
		if len(a) != len(b) {
			return len(a) - len(b)
		}
		if a != b {
			return strings.Compare(a, b)
		}
		x, y = left, right
	}
	return len(x) - len(y)
}
