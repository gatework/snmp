package protocol

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/gosnmp/gosnmp"

	"github.com/gatework/snmp/internal/model"
)

func TestReader_WalkNext(t *testing.T) {
	t.Parallel()
	r := script(t)
	r.request = func(_ context.Context, op gosnmp.PDUType, _ model.OID, n uint32) (*gosnmp.SnmpPacket, error) {
		if n != 0 || op != gosnmp.GetNextRequest {
			t.Fatal("expected GETNEXT")
		}
		return response(endAt(string(root))), nil
	}
	st, err := r.WalkNext(t.Context(), root, func(model.Index, model.Value) error { return errors.New("unexpected callback") })
	if err != nil || st.Completion != model.Complete {
		t.Fatal(err, st)
	}
}

func TestReader_OperationBudget(t *testing.T) {
	t.Parallel()
	session := localSession(t)
	session.Retries = 3
	session.Timeout = 50 * time.Millisecond
	sent := 0
	session.OnSent = func(*gosnmp.GoSNMP) { sent++ }
	r, err := New(session, Limits{Rows: 1, Requests: 2}, false)
	if err != nil {
		t.Fatal(err)
	}
	ctx := r.WithBudget(t.Context())
	_, err = r.Read(ctx, root)
	if !errors.Is(err, ErrTransport) || !errors.Is(err, ErrRequestTimeout) || sent != 2 {
		t.Fatal(err, sent)
	}
	_, err = r.Read(r.WithBudget(ctx), root)
	if !errors.Is(err, ErrBudgetExceeded) || sent != 2 {
		t.Fatal(err, sent)
	}
}

func TestWireConn_OneSend(t *testing.T) {
	t.Parallel()
	// A v3 Report can cause a second Write even when Retries is zero.
	// Exercise that case at the connection boundary.
	local, remote := net.Pipe()
	defer local.Close()
	defer remote.Close()
	wire := wireConn{Conn: local, check: t.Context().Err, budget: &budget{requests: 3, bytes: 2}, attempt: &SetAttempt{}}
	if err := local.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { _, err := remote.Read(make([]byte, 1)); done <- err }()
	n, err := wire.Write([]byte{1})
	if peerErr := <-done; peerErr != nil || err != nil || n != 1 {
		t.Fatal(peerErr, err, n)
	}
	if _, err := wire.Write([]byte{2}); !errors.Is(err, model.ErrIncomplete) {
		t.Fatal(err)
	}
	if wire.budget.requests != 2 {
		t.Fatal("retransmission consumed budget")
	}
}

func TestReader_TransportScope(t *testing.T) {
	t.Parallel()
	session := &gosnmp.GoSNMP{Version: gosnmp.Version3, MsgFlags: gosnmp.AuthPriv | gosnmp.Reportable, ContextName: "blue", SecurityModel: gosnmp.UserSecurityModel}
	p := &gosnmp.SnmpPacket{MsgFlags: gosnmp.AuthPriv, SecurityModel: gosnmp.UserSecurityModel, ContextName: "blue"}
	user := &gosnmp.UsmSecurityParameters{UserName: "reader", AuthoritativeEngineID: "lab-1"}
	peer := &gosnmp.UsmSecurityParameters{UserName: "reader", AuthoritativeEngineID: "lab-1"}
	session.SecurityParameters = user
	p.SecurityParameters = peer
	if !sameScope(session, p) {
		t.Fatal("valid response refused")
	}
	peer.UserName = "other"
	if sameScope(session, p) {
		t.Fatal("accepted another user")
	}
	peer.UserName = user.UserName
	peer.AuthoritativeEngineID = "lab-2"
	if sameScope(session, p) {
		t.Fatal("accepted another engine")
	}
	peer.AuthoritativeEngineID = user.AuthoritativeEngineID
	p.MsgFlags = gosnmp.AuthNoPriv
	if sameScope(session, p) {
		t.Fatal("accepted wrong security level")
	}
	p.MsgFlags = gosnmp.AuthPriv
	p.ContextName = "green"
	if sameScope(session, p) {
		t.Fatal("accepted another context")
	}
	if !errors.Is(transportError(errors.New("private diagnostics")), ErrTransport) {
		t.Fatal("unclassified transport failure")
	}
}

func TestUnsharedBudgets(t *testing.T) {
	t.Parallel()
	first, second := script(t), script(t)
	first.limits = Limits{Requests: 1, Bytes: 100}
	second.limits = Limits{Requests: 3, Bytes: 100}
	ctx := first.WithBudget(t.Context())
	ctx = second.WithBudget(ctx)
	one, _ := ctx.Value(budgetKey{first}).(*budget)
	two, _ := ctx.Value(budgetKey{second}).(*budget)
	a := wireConn{budget: one, check: ctx.Err}
	b := wireConn{budget: two, check: ctx.Err}
	if err := a.beforeSend(); err != nil {
		t.Fatal(err)
	}
	if err := b.beforeSend(); err != nil {
		t.Fatal(err)
	}
}

func TestSharedBudgetAcrossConcurrentReaders(t *testing.T) {
	t.Parallel()
	ctx := WithCollectionBudget(t.Context(), 13, 1024)
	// Joining a collection never expands the parent limits. Each reader is
	// entitled to at most one packet, even with aggregate capacity left.
	ctx = WithCollectionBudget(ctx, 100, 2048)
	results := make(chan error, 32)
	for range cap(results) {
		r := script(t)
		r.limits = Limits{Requests: 1, Bytes: 256}
		go func() {
			wire := wireConn{budget: r.newBudget(ctx), check: ctx.Err}
			first := wire.beforeSend()
			if _, err := wire.received(1, nil); err != nil {
				t.Error(err)
			}
			if err := wire.beforeSend(); !errors.Is(err, ErrBudgetExceeded) {
				t.Errorf("local cap ignored: %v", err)
			}
			results <- first
		}()
	}
	accepted := 0
	for range cap(results) {
		if err := <-results; err == nil {
			accepted++
		} else if !errors.Is(err, ErrBudgetExceeded) {
			t.Error(err)
		}
	}
	if accepted != 13 {
		t.Fatalf("allowed %d requests, want 13", accepted)
	}
}

func TestProtocolErrors(t *testing.T) {
	t.Parallel()
	for _, cause := range []error{
		gosnmp.ErrUnknownUsername, gosnmp.ErrUnknownSecurityLevel, gosnmp.ErrWrongDigest,
		gosnmp.ErrDecryption, gosnmp.ErrUnknownSecurityModels, gosnmp.ErrInvalidMsgs,
		gosnmp.ErrUnknownPDUHandlers, gosnmp.ErrUnknownReportPDU,
		gosnmp.ErrNotInTimeWindow, gosnmp.ErrUnknownEngineID,
	} {
		got := transportError(errors.Join(cause, errors.New("private diagnostics")))
		if !errors.Is(got, ErrProtocolRejected) || !errors.Is(got, ErrTransport) || errors.Is(got, cause) || CanRetryBulk(got) {
			t.Fatal(cause, got)
		}
	}
	p := response()
	p.Error = gosnmp.NoAccess
	if _, err := script(t, p).Read(t.Context(), root); !errors.Is(err, ErrProtocolRejected) || CanRetryBulk(err) {
		t.Fatal(err)
	}
	if _, err := script(t, p).Walk(t.Context(), root, func(model.Index, model.Value) error { return nil }); !errors.Is(err, ErrProtocolRejected) || CanRetryBulk(err) {
		t.Fatal(err)
	}
	if err := verifyResponse(p, nil); !errors.Is(err, ErrProtocolRejected) {
		t.Fatal(err)
	}
	if err := transportError(gosnmp.ErrMaxRetriesExceeded); errors.Is(err, ErrRequestTimeout) || CanRetryBulk(err) {
		t.Fatal(err)
	}
	for _, err := range []error{model.ErrMalformed, errors.Join(ErrTransport, ErrBudgetExceeded), errors.Join(model.ErrIncomplete, ErrProtocolRejected), context.DeadlineExceeded, context.Canceled, NextError{ErrRequestTimeout}, transportError(errors.New("unknown"))} {
		if CanRetryBulk(err) {
			t.Errorf("unexpected restart %v", err)
		}
	}
	for _, err := range []error{ErrTransport, ErrRequestTimeout, model.ErrIncomplete} {
		if !CanRetryBulk(err) {
			t.Errorf("missing restart %v", err)
		}
	}
}

func TestTerminalReportAfterResync(t *testing.T) {
	t.Parallel()
	session := localSession(t)
	session.Version = gosnmp.Version3
	session.SecurityModel = gosnmp.UserSecurityModel
	session.SecurityParameters = &gosnmp.UsmSecurityParameters{UserName: "reader", AuthoritativeEngineID: "lab-1"}
	r, err := New(session, Limits{Rows: 1}, false)
	if err != nil {
		t.Fatal(err)
	}
	// A second time-window Report may be returned as a packet with nil
	// error after the library has already tried to synchronize the engine.
	report := &gosnmp.SnmpPacket{
		Version: session.Version, PDUType: gosnmp.Report,
		SecurityModel: session.SecurityModel, SecurityParameters: session.SecurityParameters,
		Variables: []gosnmp.SnmpPDU{{Name: ".1.3.6.1.6.3.15.1.1.2.0", Type: gosnmp.Counter32, Value: uint32(1)}},
	}
	_, err = r.exchange(r.WithBudget(t.Context()), nil, func(*gosnmp.GoSNMP) (*gosnmp.SnmpPacket, error) { return report, nil })
	if !errors.Is(err, ErrProtocolRejected) || !errors.Is(err, ErrTransport) || CanRetryBulk(err) {
		t.Fatal(err)
	}
}
