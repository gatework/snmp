package snmp

import (
	"context"

	"github.com/gatework/snmp/internal/change"
)

// Changes is a device-bound planning and execution capability.
type Changes struct{ d *Device }

// Change is a typed proposal. Construct one with a Set, Create or Delete function.
type Change struct{ request Intent }

// Intent is a detached business request for review in a serialized plan.
type Intent = change.Request

// ChangeAction identifies the operation to authorize in an Intent.
type ChangeAction = change.Operation

// Actions distinguish the requested changes, including opposite membership edits.
const (
	ActionSetName          ChangeAction = change.Name
	ActionSetContact       ChangeAction = change.Contact
	ActionSetLocation      ChangeAction = change.Location
	ActionSetPortAlias     ChangeAction = change.PortAlias
	ActionSetPortName      ChangeAction = change.PortName
	ActionSetPortAdmin     ChangeAction = change.PortAdmin
	ActionSetPortSpeed     ChangeAction = change.PortSpeed
	ActionSetPortDuplex    ChangeAction = change.PortDuplex
	ActionSetPortVLAN      ChangeAction = change.PortVLAN
	ActionSetPVID          ChangeAction = change.PortPVID
	ActionSetUntaggedVLAN  ChangeAction = change.NativeVLAN
	ActionAddTaggedVLAN    ChangeAction = change.TagVLAN
	ActionRemoveTaggedVLAN ChangeAction = change.UntagVLAN
	ActionCreateVLAN       ChangeAction = change.CreateVLAN
	ActionDeleteVLAN       ChangeAction = change.DeleteVLAN
	ActionSetVLANName      ChangeAction = change.VLANName
	ActionSetPower         ChangeAction = change.Power
	ActionSetPortPower     ChangeAction = change.PortPower
	ActionSetEntityAlias   ChangeAction = change.EntityAlias
	ActionSetAssetID       ChangeAction = change.AssetID
	ActionSetCDP           ChangeAction = change.CDP
	ActionSetCDPInterval   ChangeAction = change.CDPInterval
	ActionSetCDPHoldTime   ChangeAction = change.CDPHoldTime
)

// Intent returns a copy of the proposed operation and its typed parameters.
func (c Change) Intent() Intent { return c.request }

// Plan is a credential-free immutable v4 plan.
type Plan = change.Plan

// Assignment describes one field in a reviewed SET.
type Assignment = change.Assignment

// ChangeEffect is a required read-only postcondition.
type ChangeEffect = change.Effect

// ChangeResolution describes the selected resolver and its mapping inputs.
type ChangeResolution = change.Resolution

// ChangeMapping is the relevant numeric projection of one complete source table.
type ChangeMapping = change.Mapping

// ChangeInput records a read-only prerequisite of a resolved change.
type ChangeInput = change.Input

// Approval refers to the caller's authorization for one digest.
type Approval = change.Approval

// ApprovalVerifier authenticates and consumes the authorization in the calling application.
type ApprovalVerifier = change.ApprovalVerifier

// ChangeResult reports each attempted or pending step and independent readbacks.
type ChangeResult = change.Result

// ChangeState classifies a step or the final business outcome.
type ChangeState = change.State

// ChangeStep records the result of a batch.
type ChangeStep = change.Step

// Readback is one verified or uncertain observation.
type Readback = change.Readback

// Step outcomes distinguish no attempt, no work, confirmation and uncertainty.
const (
	ChangePending   = change.Pending
	ChangeSatisfied = change.Satisfied
	ChangeVerified  = change.Verified
	ChangeUncertain = change.Uncertain
)

// Change errors are suitable for errors.Is.
var (
	// ErrAlreadySatisfied means a RapidCity access VLAN is already configured.
	// Check this before ErrChangeConflict. No executable plan is returned.
	ErrAlreadySatisfied = change.ErrAlreadySatisfied
	ErrChangeConflict   = change.ErrConflict
	ErrInvalidChange    = change.ErrInvalid
	ErrChangeUnverified = change.ErrUnverified
	ErrApproval         = change.ErrApproval
)

// ParsePlan accepts v4 envelopes only. Older decisions require a new plan and approval.
func ParsePlan(data []byte) (Plan, error) { return change.ParsePlan(data) }

// ParsePlanContext checks the same offline envelope as ParsePlan and honors
// request cancellation during the local replay of mapping evidence.
func ParsePlanContext(ctx context.Context, data []byte) (Plan, error) {
	return change.ParsePlanContext(ctx, data)
}

// Plan reads the live prerequisites. It never sends SET.
func (c Changes) Plan(ctx context.Context, changes ...Change) (Plan, error) {
	requests := make([]Intent, len(changes))
	for i, v := range changes {
		requests[i] = v.request
	}
	owner, err := c.enter()
	if err != nil {
		return Plan{}, err
	}
	defer owner.exclusive.Store(false)
	return owner.session.Plan(ctx, requests...)
}

// Execute requires a current device view and explicit external authorization.
// Discovery and other change attempts fail fast during the decision.
func (c Changes) Execute(ctx context.Context, plan Plan, approval Approval, verify ApprovalVerifier) (ChangeResult, error) {
	owner, err := c.enter()
	if err != nil {
		return ChangeResult{}, err
	}
	defer owner.exclusive.Store(false)
	return owner.session.Execute(ctx, plan, approval, verify)
}

// Verify checks final values independently without issuing SET.
func (c Changes) Verify(ctx context.Context, plan Plan) (ChangeResult, error) {
	owner, err := c.enter()
	if err != nil {
		return ChangeResult{}, err
	}
	defer owner.exclusive.Store(false)
	return owner.session.Verify(ctx, plan)
}

func (c Changes) enter() (*Client, error) {
	if c.d == nil || c.d.owner == nil || c.d.scoped {
		return nil, ErrUnsupported
	}
	owner := c.d.owner
	if !owner.exclusive.CompareAndSwap(false, true) {
		return nil, ErrChangeConflict
	}
	if owner.Device() != c.d || c.d.engine.ReadOnly {
		owner.exclusive.Store(false)
		return nil, ErrChangeConflict
	}
	return owner, nil
}
