package snmp_test

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gatework/snmp"
)

// A previously acquired handle must fail before transport or approval, even
// after rediscovering the same driver or reverting to the standard profile.
func TestStaleChangeHandles(t *testing.T) {
	t.Parallel()
	c := openClient(t, recorded(t, "lab"))
	ctx := t.Context()
	first, err := c.Discover(ctx)
	if err != nil {
		t.Fatal(err)
	}
	old := first.Changes()
	second, err := c.Discover(ctx)
	if err != nil || first.Profile().Driver != second.Profile().Driver {
		t.Fatalf("expected same driver on rediscovery, got %v", err)
	}
	checkChangeConflict(ctx, t, old, snmp.Plan{})
	current := second.Changes()
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err = c.Discover(canceled); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	checkChangeConflict(ctx, t, current, snmp.Plan{})
	if _, err = c.Discover(ctx); err != nil {
		t.Fatal("conflicting handles retained ownership", err)
	}
}

func checkChangeConflict(ctx context.Context, t *testing.T, changes snmp.Changes, plan snmp.Plan) {
	t.Helper()
	if _, err := changes.Plan(ctx, snmp.SetName("pending")); !errors.Is(err, snmp.ErrChangeConflict) {
		t.Errorf("Plan returned %v", err)
	}
	if _, err := changes.Verify(ctx, plan); !errors.Is(err, snmp.ErrChangeConflict) {
		t.Errorf("Verify returned %v", err)
	}
	refuse := func(context.Context, snmp.Plan, snmp.Approval) error {
		t.Error("unexpected approval request")
		return snmp.ErrApproval
	}
	approval := snmp.Approval{Digest: plan.Digest(), Reference: "nested"}
	if _, err := changes.Execute(ctx, plan, approval, refuse); !errors.Is(err, snmp.ErrChangeConflict) {
		t.Errorf("Execute returned %v", err)
	}
}

func TestApprovalExcludesDiscoveryAndChanges(t *testing.T) {
	t.Parallel()
	server, port := loopback(t)
	done := make(chan error, 1)
	go func() { done <- serveChanges(server, false, 1, 0) }()
	defer func() {
		server.Close()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()
	ctx := t.Context()
	cfg := snmp.Config{Target: "127.0.0.1", Port: port, Community: "writer-fixture", AllowWrite: true, Timeout: time.Second}
	c, err := snmp.Dial(ctx, cfg, snmp.WithDeviceID("asset-1"))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	d := c.Device()
	changes := d.Changes()
	p, err := changes.Plan(ctx, snmp.SetName("pending"))
	if err != nil || p.DeviceID() != "asset-1" {
		t.Fatalf("plan failed or incorrect asset %q: %v", p.DeviceID(), err)
	}
	called := false
	reject := func(ctx context.Context, _ snmp.Plan, _ snmp.Approval) error {
		called = true
		if _, e := c.Discover(ctx); !errors.Is(e, snmp.ErrChangeConflict) || c.Device() != d {
			t.Error("discovery during approval", e)
		}
		checkChangeConflict(ctx, t, changes, p)
		return snmp.ErrApproval
	}
	approval := snmp.Approval{Digest: p.Digest(), Reference: "deny"}
	if _, err = changes.Execute(ctx, p, approval, reject); !errors.Is(err, snmp.ErrApproval) || !called {
		t.Fatal("expected rejection by verifier", err)
	}
	if _, err = changes.Plan(ctx, snmp.SetName("again")); err != nil {
		t.Fatal("approval retained ownership", err)
	}
}

func TestUnboundChangeHandles(t *testing.T) {
	t.Parallel()
	var d snmp.Device
	if _, err := d.Changes().Plan(t.Context(), snmp.SetName("pending")); !errors.Is(err, snmp.ErrUnsupported) {
		t.Error(err)
	}
}

// Hold the first approval open while a second goroutine tries the exact
// same plan. Only the winning request may consume approval or send a SET.
func TestConcurrentChangeApproval(t *testing.T) {
	t.Parallel()
	server, port := loopback(t)
	done := make(chan error, 1)
	go func() { done <- serveChanges(server, false, 1, 1) }()
	defer func() {
		server.Close()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	cfg := snmp.Config{Target: "127.0.0.1", Port: port, Community: "writer-fixture", AllowWrite: true, Timeout: time.Second}
	c, err := snmp.Dial(ctx, cfg)
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	defer c.Close()
	defer cancel()
	changes := c.Device().Changes()
	p, err := changes.Plan(ctx, snmp.SetName("approved"))
	if err != nil {
		t.Fatal(err)
	}
	approval := snmp.Approval{Digest: p.Digest(), Reference: "once"}
	entered, release := make(chan struct{}), make(chan struct{})
	var calls atomic.Int32
	verify := func(ctx context.Context, p snmp.Plan, a snmp.Approval) error {
		if calls.Add(1) != 1 || a.Digest != p.Digest() {
			return snmp.ErrApproval
		}
		close(entered)
		select {
		case <-release:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	result := make(chan error, 1)
	go func() {
		_, e := changes.Execute(ctx, p, approval, verify)
		result <- e
	}()
	select {
	case <-entered:
	case e := <-result:
		t.Fatal("execution ended before approval", e)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if _, e := changes.Execute(ctx, p, approval, verify); !errors.Is(e, snmp.ErrChangeConflict) {
		t.Error("concurrent approval request", e)
	}
	close(release)
	if err = <-result; err != nil || calls.Load() != 1 {
		t.Fatal(err, calls.Load())
	}
}
