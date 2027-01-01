package driver

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/gatework/snmp/internal/change"
	"github.com/gatework/snmp/internal/protocol"
)

// Plan reads prerequisites without SET. Multiple direct requests are
// submitted as one PDU. A vendor operation must be planned alone.
func (c *Client) Plan(ctx context.Context, changes ...change.Request) (change.Plan, error) {
	if c.target == "" {
		return change.Plan{}, fmt.Errorf("%w: target required", ErrUnsupported)
	}
	ctx = c.session.Budget(c.session.Independent(ctx))
	op := c.session.Begin(ctx, traversalPolicy(c.Profile()))
	return change.NewPlan(ctx, op, c.changeIdentity(), c.discoveredOID, changes)
}

// Execute validates the caller's approval, rebuilds the plan from current
// state, and sends each reviewed PDU at most once. It stops on every transport
// error, even when the subsequent readback shows the intended state.
func (c *Client) Execute(ctx context.Context, plan change.Plan, approval change.Approval, verify change.ApprovalVerifier) (change.Result, error) {
	if err := ctx.Err(); err != nil {
		return change.Result{}, err
	}
	if c.writer == nil || c.session == nil {
		return change.Result{}, fmt.Errorf("%w: read-only client", ErrUnsupported)
	}
	if err := c.matchPlan(plan); err != nil {
		return change.Result{}, err
	}
	if verify == nil || strings.TrimSpace(approval.Reference) == "" || approval.Digest != plan.Digest() {
		return change.Result{}, change.ErrApproval
	}
	if err := c.session.Use(ctx, func() error { return nil }); err != nil {
		return change.Result{}, err
	}
	// Never hold a session or client lock while invoking external code.
	if err := verify(ctx, plan, approval); err != nil {
		return change.Result{}, errors.Join(change.ErrApproval, err)
	}
	// The callback can outlive the caller's deadline. No precondition
	// has failed if the request was canceled while awaiting approval.
	if err := ctx.Err(); err != nil {
		return change.Result{}, err
	}
	if err := c.matchPlan(plan); err != nil {
		return change.Result{}, err
	}
	// Keep one wire budget but take fresh observations at each change boundary.
	ctx = c.session.Budget(c.session.Independent(ctx))
	op := c.session.Begin(ctx, traversalPolicy(c.Profile()))
	exec := change.Executor{Fresh: func() Reader { return op.Fresh() }, SetOnce: c.setOnce}
	return exec.Execute(ctx, plan)
}

// Verify rechecks only the plan's final postconditions, without transmitting
// any SET. It can be called with a fresh context after a canceled operation.
func (c *Client) Verify(ctx context.Context, plan change.Plan) (change.Result, error) {
	if err := c.matchPlan(plan); err != nil {
		return change.Result{}, err
	}
	ctx = c.session.Budget(c.session.Independent(ctx))
	op := c.session.Begin(ctx, traversalPolicy(c.Profile()))
	return change.Verify(ctx, op, plan)
}

func (c *Client) changeIdentity() change.Endpoint {
	profile := c.Profile()
	version := c.CatalogVersion
	if version == "" {
		version = "netdisco-mibs-4.065"
	}
	return change.Endpoint{
		Target: c.target, Scope: c.scope, DeviceID: c.DeviceID,
		DriverID: profile.Driver, CatalogVersion: version,
	}
}

func (c *Client) matchPlan(p change.Plan) error {
	if c.discoveredOID != "" && p.ObjectID() != c.discoveredOID {
		return fmt.Errorf("%w: discovered sysObjectID mismatch", change.ErrConflict)
	}
	if !change.Matches(p, c.changeIdentity()) {
		return fmt.Errorf("%w: device, scope, driver, catalog or policy mismatch", change.ErrConflict)
	}
	return nil
}

// A managed writer distinguishes local rejections from uncertain delivery.
// For other writers a call to Set is conservatively treated as an attempt.
func (c *Client) setOnce(ctx context.Context, batch []VarBind, reserve int) (bool, error) {
	type onceWriter interface {
		SetOnce(ctx context.Context, batch []VarBind, reserve int) (protocol.SetAttempt, error)
	}
	var attempted bool
	err := c.session.Use(ctx, func() error {
		if w, ok := c.writer.(onceWriter); ok {
			attempt, err := w.SetOnce(ctx, batch, reserve)
			attempted = attempt.Attempted()
			return err
		}
		attempted = true
		return c.writer.Set(ctx, batch)
	})
	return attempted, err
}
