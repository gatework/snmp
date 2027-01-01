package change

import (
	"context"
	"errors"
	"slices"

	"github.com/gatework/snmp/internal/model"
)

// ErrApproval indicates missing, mismatched or denied authorization.
var ErrApproval = errors.New("snmp: approval required")

// Plan contains an immutable, versioned decision for one device and scope.
// Its digest is an identifier, never an authorization credential.
type Plan struct{ doc Document }

// NewPlan observes all required inputs before returning an immutable plan.
func NewPlan(ctx context.Context, r model.Reader, e Endpoint, discovered model.OID, requests []Request) (Plan, error) {
	doc, err := build(ctx, r, e, discovered, requests)
	return Plan{doc: doc}, err
}

// Digest returns the SHA-256 identifier to bind to an approval record.
func (p Plan) Digest() string { return p.doc.Digest() }

// Target identifies the device endpoint without authentication material.
func (p Plan) Target() string { return p.doc.Target }

// Scope identifies the specific management context.
func (p Plan) Scope() string { return p.doc.Scope }

// Version returns the wire format reviewed by the approver.
func (p Plan) Version() int { return p.doc.Version }

// DeviceID returns the application device ID or an endpoint-derived fallback.
func (p Plan) DeviceID() string { return p.doc.DeviceID }

// DriverID identifies the native driver selecting the write policy.
func (p Plan) DriverID() string { return p.doc.DriverID }

// CatalogVersion identifies the immutable catalog used at planning time.
func (p Plan) CatalogVersion() string { return p.doc.CatalogVersion }

// PolicyVersion identifies the reviewed write rules and their field metadata.
func (p Plan) PolicyVersion() string { return p.doc.PolicyVersion }

// ObjectID returns the sysObjectID observed when planning.
func (p Plan) ObjectID() model.OID { return p.doc.ObjectID }

// Requests returns the logical changes as submitted to the planner.
func (p Plan) Requests() []Request { return slices.Clone(p.doc.Requests) }

// Steps returns an independent copy of the ordered SET batches.
func (p Plan) Steps() [][]Assignment {
	out := make([][]Assignment, len(p.doc.Steps))
	for i, step := range p.doc.Steps {
		out[i] = slices.Clone(step)
		for j, a := range step {
			out[i][j].Before = a.Before.Clone()
			out[i][j].Set = a.Set.Clone()
			out[i][j].After = a.After.Clone()
		}
	}
	return out
}

// Effects returns required read-only postconditions, including automatic VLAN membership and preserved MAU settings.
func (p Plan) Effects() []Effect {
	out := slices.Clone(p.doc.Effects)
	for i := range out {
		out[i].Expected = out[i].Expected.Clone()
	}
	return out
}

// MarshalJSON exports v4 JSON for asynchronous review. Treat device
// configuration as sensitive even though no session credentials are included.
func (p Plan) MarshalJSON() ([]byte, error) { return p.doc.Export() }

// UnmarshalJSON applies the same checks as ParsePlan. A failed decode
// leaves the receiver unchanged and cannot alter previously copied plans.
func (p *Plan) UnmarshalJSON(data []byte) error {
	if p == nil {
		return ErrInvalid
	}
	next, err := ParsePlan(data)
	if err != nil {
		return err
	}
	*p = next
	return nil
}

// ParsePlan checks the version, checksum and destination catalog. A parsed
// plan still requires independent approval and fresh validation before SET.
func ParsePlan(data []byte) (Plan, error) {
	return ParsePlanContext(context.Background(), data)
}

// ParsePlanContext checks a plan offline and honors cancellation during resolver replay.
func ParsePlanContext(ctx context.Context, data []byte) (Plan, error) {
	d, err := parseDocument(ctx, data)
	return Plan{doc: d}, err
}

// Approval refers to a decision stored by the caller. Reference must be
// non-secret. Do not embed tokens, keys or signatures in this field.
type Approval struct {
	Digest    string
	Reference string
}

// ApprovalVerifier must authenticate the decision, enforce operator and
// scope permissions, check expiration, and atomically consume a one-time
// authorization for this exact digest. A nil error explicitly authorizes it.
type ApprovalVerifier func(ctx context.Context, plan Plan, approval Approval) error

// Matches compares the execution endpoint to the approved plan.
func Matches(p Plan, e Endpoint) bool { return p.doc.Matches(e) }
