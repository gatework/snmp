// Package change translates typed configuration requests to reviewable SNMP
// transactions. A serialized plan never grants permission to write.
package change

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/gatework/snmp/internal/model"
)

// Assignment separates the wire value from the expected readback. For
// example, writing createAndGo to RowStatus should be observed as active.
type Assignment struct {
	Key    string      `json:"key"`
	Index  string      `json:"index"`
	OID    model.OID   `json:"oid"`
	Before model.Value `json:"before"`
	Set    model.Value `json:"set"`
	After  model.Value `json:"after"`
}

// Effect is a required final condition on a field the SDK only reads.
type Effect struct {
	Key      string      `json:"key"`
	Index    string      `json:"index"`
	OID      model.OID   `json:"oid"`
	Expected model.Value `json:"expected"`
}

// Document is the immutable payload reviewed by the caller.
type Document struct {
	Endpoint
	PolicyVersion string         `json:"policy_version"`
	ObjectID      model.OID      `json:"sys_object_id"`
	Version       int            `json:"version"`
	ID            string         `json:"id"`
	Requests      []Request      `json:"requests"`
	Preconditions string         `json:"preconditions"`
	Resolution    *Resolution    `json:"resolution,omitempty"`
	Steps         [][]Assignment `json:"steps"`
	Effects       []Effect       `json:"effects,omitempty"`
}

type envelope struct {
	Document Document `json:"plan"`
	Digest   string   `json:"sha256"`
}

const (
	version     = 4
	maxBytes    = 1 << 20
	maxRequests = 32
	maxSteps    = 128
)

var (
	// ErrInvalid denotes an invalid request, plan or unsupported wire shape.
	ErrInvalid = errors.New("invalid SNMP change")
	// ErrConflict indicates an ambiguous or stale precondition.
	ErrConflict = errors.New("SNMP change precondition failed")
	// ErrAlreadySatisfied is a proven no-op at initial planning only.
	ErrAlreadySatisfied = fmt.Errorf("%w: requested VLAN already configured", ErrConflict)
	// ErrUnverified denotes an incomplete or conflicting readback.
	ErrUnverified = errors.New("SNMP change not verified")
)

func hash(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// Digest binds the approval to everything that can affect execution.
func (d Document) Digest() string {
	data, _ := json.Marshal(d)
	return hash(data)
}

// Export returns the canonical v4 envelope.
func (d Document) Export() ([]byte, error) {
	if len(d.Steps) == 0 {
		return nil, ErrInvalid
	}
	return json.Marshal(envelope{d, d.Digest()})
}

// Parse accepts only unambiguous canonical JSON, allowing re-indentation.
// The digest detects accidental damage. Authenticity is checked externally.
func Parse(data []byte) (Document, error) {
	return parseDocument(context.Background(), data)
}

func parseDocument(ctx context.Context, data []byte) (Document, error) {
	if err := ctx.Err(); err != nil {
		return Document{}, err
	}
	var wire envelope
	if len(data) > maxBytes || json.Unmarshal(data, &wire) != nil {
		return Document{}, ErrInvalid
	}
	d := wire.Document
	var compact bytes.Buffer
	canon, err := d.Export()
	if err != nil || json.Compact(&compact, data) != nil || !bytes.Equal(canon, compact.Bytes()) {
		return Document{}, ErrInvalid
	}
	if err = d.validate(); err != nil {
		return Document{}, err
	}
	if err = d.validateResolution(ctx); err != nil {
		return Document{}, err
	}
	return d, nil
}

func validText(s string, limit int) bool {
	return utf8.ValidString(s) && len(s) <= limit && !strings.ContainsFunc(s, func(r rune) bool { return r < ' ' || r == 127 })
}

func validHex(s string, n int) bool {
	_, err := hex.DecodeString(s)
	return len(s) == n && err == nil
}

// Recheck repeats resolution, lookups and all business rules against the live
// reader. Only the rebuilt bindings are eligible for transmission.
func (d Document) Recheck(ctx context.Context, r model.Reader) (Document, error) {
	fresh, err := d.rebuild(ctx, r)
	if err != nil {
		return Document{}, errors.Join(ErrConflict, err)
	}
	if fresh.Digest() != d.Digest() {
		return Document{}, ErrConflict
	}
	return fresh, nil
}

// Direct proposals have a fixed one-to-one mapping that can be checked
// before review. Vendor operations may depend on live table joins and are
// rebuilt during execution, along with all preconditions.
func (d Document) validateDirectBatch() error {
	if d.rule(d.Requests[0]).Resolver != "" {
		return nil
	}
	if len(d.Steps) != 1 || len(d.Steps[0]) != len(d.Requests) || len(d.Effects) != 0 {
		return ErrInvalid
	}
	changed := false
	for i, q := range d.Requests {
		key, index, value, err := q.direct(d.rule(q))
		a := d.Steps[0][i]
		if err != nil || a.Key != key || a.Index != index || a.Before.Kind == model.Missing ||
			a.Set.BERType != value.BERType || !equal(a.Set, value) ||
			a.After.BERType != value.BERType || !equal(a.After, value) {
			return ErrInvalid
		}
		changed = changed || !equal(a.Before, a.After)
	}
	if !changed {
		return ErrInvalid
	}
	return nil
}

func (d Document) rule(q Request) rule { return policies()[d.DriverID][q.Action] }

func (d Document) validateHeader() error {
	if d.Version != version || d.PolicyVersion != policyVersion() || !d.valid() || !validHex(d.ID, 32) ||
		len(d.Requests) == 0 || len(d.Requests) > maxRequests {
		return ErrInvalid
	}
	for _, q := range d.Requests {
		if !q.valid() {
			return ErrInvalid
		}
		r := d.rule(q)
		if len(r.Targets) == 0 {
			return model.ErrUnsupported
		}
		if q.MAU != 0 && r.Resolver != "mau" && r.Resolver != "c6500" {
			return model.ErrUnsupported
		}
		if r.Resolver != "" {
			if len(d.Requests) != 1 {
				return fmt.Errorf("%w: vendor changes require a separate plan", ErrInvalid)
			}
			continue
		}
		if _, _, _, err := q.direct(r); err != nil {
			return err
		}
	}
	return nil
}

func (d Document) validate() error {
	if err := d.validateHeader(); err != nil {
		return err
	}
	if oid, err := model.ParseOID(string(d.ObjectID)); err != nil || oid != d.ObjectID || d.DeviceID == "" {
		return ErrInvalid
	}
	if !validHex(d.Preconditions, 64) || len(d.Steps) == 0 || len(d.Steps) > maxSteps {
		return ErrInvalid
	}
	if err := d.validateDirectBatch(); err != nil {
		return err
	}
	// All resolved destinations must be explicitly granted for this single
	// intent. Direct batches are also checked in order against each request.
	rule := d.rule(d.Requests[0])
	for _, step := range d.Steps {
		if len(step) == 0 || len(step) > maxRequests {
			return ErrInvalid
		}
		seen := make(map[model.OID]bool)
		for _, a := range step {
			if rule.Resolver != "" && !slices.Contains(rule.Targets, a.Key) {
				return ErrInvalid
			}
			oid, err := destination(a.Key, a.Index, a.Set)
			if err != nil || a.OID != oid || seen[oid] || !compatible(a.Before, a.Set) || !compatible(a.After, a.Set) {
				return ErrInvalid
			}
			seen[oid] = true
		}
	}
	return d.validateEffects()
}

// Only the reviewed MAU invariants and implicit bridge memberships are
// permitted. Both must identify the exact instance approved in the request.
func (d Document) validateEffects() error {
	switch d.Steps[0][0].Key {
	case ifMauDefaultType, ifMauAutoNegAdminStatus:
		return d.validateMedia()
	}
	q := d.Requests[0]
	bridge := d.Resolution != nil && d.Resolution.Branch == bridgeBranch
	needsMembership := bridge && (q.Action == PortVLAN || q.Action == PortPVID) && (d.rule(q).Resolver == "hp" || d.rule(q).Resolver == "extreme")
	if !needsMembership {
		if len(d.Effects) != 0 {
			return ErrInvalid
		}
		return nil
	}
	if len(d.Effects) != 2 || d.Effects[0].Key != dot1qVLANStaticEgressPorts || d.Effects[1].Key != dot1qVLANStaticUntaggedPorts {
		return ErrInvalid
	}
	for _, effect := range d.Effects {
		b, ok := lookup(effect.Key)
		oid, err := resolve(b, effect.Index)
		if !ok || err != nil || oid != effect.OID || effect.Index != q.vlanIndex() || effect.Expected.Kind != model.Octets || !b.permits(int64(len(effect.Expected.Bytes))) {
			return ErrInvalid
		}
	}
	return nil
}

const objectID model.OID = "1.3.6.1.2.1.1.2.0"

// Identity reads a stable model discriminator. This is not a unique serial
// number and does not replace the caller's authorization of a device.
func Identity(ctx context.Context, r model.Reader) (model.OID, error) {
	v, err := read(ctx, r, objectID)
	if err != nil {
		return "", err
	}
	oid, err := model.ParseOID(string(v.OID))
	if err != nil || oid != v.OID || v.Kind != model.ObjectID || !compatible(v, model.Value{Kind: model.ObjectID}) {
		return "", fmt.Errorf("%w: invalid sysObjectID", ErrConflict)
	}
	return oid, nil
}

// Bind the first live observation to the model that selected the native
// driver. Undiscovered standard sessions have no earlier model to compare.
func build(ctx context.Context, r model.Reader, e Endpoint, discovered model.OID, requests []Request) (Document, error) {
	if err := ctx.Err(); err != nil {
		return Document{}, err
	}
	if len(requests) == 0 || len(requests) > maxRequests {
		return Document{}, ErrInvalid
	}
	var nonce [16]byte
	rand.Read(nonce[:])
	d := Document{Endpoint: e, ObjectID: discovered, Version: version, PolicyVersion: policyVersion(), ID: hex.EncodeToString(nonce[:]), Requests: slices.Clone(requests)}
	return d.rebuild(ctx, r)
}

func (d Document) rebuild(ctx context.Context, r model.Reader) (Document, error) {
	if err := ctx.Err(); err != nil {
		return Document{}, err
	}
	if err := d.validateHeader(); err != nil {
		return Document{}, err
	}
	identity, err := Identity(ctx, r)
	if err != nil {
		return Document{}, err
	}
	if d.ObjectID != "" && d.ObjectID != identity {
		return Document{}, ErrConflict
	}
	d.ObjectID = identity
	d.Endpoint = d.bound(string(identity))
	initial := len(d.Steps) == 0
	d.Steps = nil
	d.Effects = nil
	d.Resolution = nil
	p := planner{doc: &d, reader: r, observed: map[model.OID]model.Value{objectID: {Kind: model.ObjectID, OID: identity}}, current: make(map[model.OID]model.Value)}
	q := d.Requests[0]
	if resolver := d.rule(q).Resolver; resolver != "" {
		d.Resolution = &Resolution{Resolver: resolver, Branch: resolver}
		p.explicit(ctx, resolver, q)
		d.Resolution.finish(d.Steps)
	} else {
		var batch []Assignment
		for _, req := range d.Requests {
			key, index, value, err := req.direct(d.rule(req))
			if err != nil {
				return Document{}, err
			}

			batch = append(batch, p.assign(ctx, key, index, value))
		}
		p.add(batch...)
	}
	if p.err != nil {
		return Document{}, p.err
	}
	if err := ctx.Err(); err != nil {
		return Document{}, err
	}
	if len(d.Steps) == 0 {
		// A reviewed change becoming redundant is drift during Recheck.
		if initial && q.Action == PortVLAN && d.rule(q).Resolver == "rapid" {
			return Document{}, ErrAlreadySatisfied
		}
		return Document{}, fmt.Errorf("%w: already in requested state", ErrConflict)
	}
	data, _ := json.Marshal(p.observed)
	d.Preconditions = hash(data)
	if err := d.validate(); err != nil {
		return Document{}, err
	}
	if data, _ = d.Export(); len(data) > maxBytes {
		return Document{}, ErrInvalid
	}
	return d, nil
}
