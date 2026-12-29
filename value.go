package snmp

import "github.com/gatework/snmp/internal/model"

// OID is a canonical dotted object identifier without a leading dot.
type OID = model.OID

// Index is a numeric instance suffix relative to a column.
type Index = model.Index

// State distinguishes a real zero from absent, invalid or unobserved data.
type State = model.State

// Completion describes coverage of the requested scope independently of each cell.
type Completion = model.Completion

// Kind identifies the representation of an SNMP value after protocol decoding.
type Kind = model.Kind

// Value holds a protocol-decoded value with its original BER tag.
type Value = model.Value

// VarBind associates a full instance identifier with one observation.
type VarBind = model.VarBind

// Symbol names a MIB object, normally qualified by its module.
type Symbol = model.Symbol

// Object associates a symbol with a complete scalar instance or a column root.
type Object = model.Object

// Registry is an immutable symbol directory.
type Registry = model.Registry

// Reader provides scalar and ordered column access to one management context.
type Reader = model.Reader

// Observation records the coverage and time of a single walk.
type Observation = model.Observation

// ErrUnsupported identifies unsupported objects and operations.
var ErrUnsupported = model.ErrUnsupported

// ErrNoSuchObject records an explicit SNMP exception in this view. It
// matches ErrUnsupported but does not establish hardware capabilities.
var ErrNoSuchObject = model.ErrNoSuchObject

// ErrReadRestricted marks a query that would need extra object access.
var ErrReadRestricted = model.ErrReadRestricted

// ErrInvalidOID denotes malformed object identifiers.
var ErrInvalidOID = model.ErrInvalidOID

// ErrMissing denotes an explicit missing object or instance.
var ErrMissing = model.ErrMissing

// ErrOfflineMiss denotes missing replay coverage.
var ErrOfflineMiss = model.ErrOfflineMiss

// ErrMalformed identifies malformed protocol values or invalid indexes.
var ErrMalformed = model.ErrMalformed

// ErrIncomplete signals that a result cannot replace a complete observation.
var ErrIncomplete = model.ErrIncomplete

// Unknown means the field was not observed.
const Unknown = model.Unknown

// Present indicates a decoded value, including zero and empty strings.
const Present = model.Present

// Absent indicates an explicitly missing field.
const Absent = model.Absent

// Invalid indicates a malformed field or an invalid derivation.
const Invalid = model.Invalid

// Unverified marks a scope whose coverage was never declared.
const Unverified = model.Unverified

// Complete indicates all requested data has a definitive outcome.
const Complete = model.Complete

// Partial preserves rows observed before interruption or decoding failure.
const Partial = model.Partial

// Unsupported indicates that a capability is unavailable.
const Unsupported = model.Unsupported

// UnknownKind is the zero value of Kind.
const UnknownKind = model.UnknownKind

// Integer selects the signed Int field.
const Integer = model.Integer

// Unsigned selects Uint for counters, gauges and time ticks.
const Unsigned = model.Unsigned

// Octets selects Bytes for binary data and encoded text.
const Octets = model.Octets

// ObjectID selects the OID field.
const ObjectID = model.ObjectID

// Missing represents a missing SNMP object or instance.
const Missing = model.Missing

// Address selects Bytes containing a network address.
const Address = model.Address

// Field associates a typed value with its observation state.
type Field[T any] = model.Field[T]

// Sample records data, scope completion and the observation timestamp.
type Sample[T any] = model.Sample[T]

// ParseOID validates and canonicalizes a numeric identifier.
func ParseOID(s string) (OID, error) { return model.ParseOID(s) }

// NewRegistry normalizes identifiers and rejects missing or duplicate symbols.
func NewRegistry(objs ...Object) (Registry, error) { return model.NewRegistry(objs...) }

// CompareArcs orders canonical decimal OIDs or suffixes numerically by component.
func CompareArcs(x, y string) int { return model.CompareArcs(x, y) }
