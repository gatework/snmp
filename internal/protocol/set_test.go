package protocol

import (
	"context"
	"errors"
	"math"
	"net"
	"testing"
	"time"

	"github.com/gosnmp/gosnmp"

	"github.com/gatework/snmp/internal/model"
)

func TestReader_SetValidation(t *testing.T) {
	t.Parallel()
	readonly := &Reader{}
	if err := readonly.Set(t.Context(), nil); !errors.Is(err, model.ErrUnsupported) {
		t.Fatal(err)
	}
	r := &Reader{writes: true}
	vb := model.VarBind{OID: root, Value: model.Value{Kind: model.Integer, Int: 2}}
	if err := r.Set(t.Context(), []model.VarBind{vb, vb}); !errors.Is(err, model.ErrMalformed) {
		t.Fatal(err)
	}
	if err := r.Set(t.Context(), nil); !errors.Is(err, model.ErrMalformed) {
		t.Fatal(err)
	}
	for _, value := range []model.Value{
		{Kind: model.UnknownKind},
		{Kind: model.Integer, Int: math.MaxInt32 + 1},
		{Kind: model.Unsigned, Uint: math.MaxUint32 + 1},
		{Kind: model.Octets, BERType: uint8(gosnmp.Integer)},
		{Kind: model.ObjectID, OID: "3.4"},
		{Kind: model.Address, Bytes: []byte{1, 2}},
		{Kind: model.Missing},
	} {
		if _, err := setPDU(model.VarBind{OID: root, Value: value}); err == nil {
			t.Fatal("accepted invalid SET value")
		}
	}
	var p []gosnmp.SnmpPDU
	for _, value := range []model.Value{
		{Kind: model.Integer, Int: -1},
		{Kind: model.Unsigned, Uint: math.MaxUint32},
		{Kind: model.Octets, Bytes: []byte{0, 1, 2}},
		{Kind: model.ObjectID, OID: "1.3.6"},
		{Kind: model.Address, Bytes: []byte{192, 0, 2, 1}},
	} {
		item, err := setPDU(model.VarBind{OID: root, Value: value})
		if err != nil {
			t.Fatal(err)
		}
		p = append(p, item)
	}
	if err := verifyResponse(response(p...), p); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []*gosnmp.SnmpPacket{
		nil, response(), response(num(1)), {PDUType: gosnmp.GetResponse, Error: gosnmp.NoAccess},
		{PDUType: gosnmp.GetResponse, ErrorIndex: 1, Variables: p},
		response(gosnmp.SnmpPDU{Type: gosnmp.Integer, Name: string(root), Value: 10}),
	} {
		if err := verifyResponse(bad, p[:1]); err == nil {
			t.Fatal("accepted incorrect SET acknowledgment")
		}
	}
}

// Use a real, silent loopback peer. The hook counts successful writes,
// independently of how the transport represents retry errors.
func TestReader_SetDoesNotRetry(t *testing.T) {
	t.Parallel()
	session := localSession(t)
	session.Retries = 3
	session.Timeout = 50 * time.Millisecond
	sent := 0
	session.OnSent = func(*gosnmp.GoSNMP) { sent++ }
	r, err := New(session, Limits{Rows: 5}, true)
	if err != nil {
		t.Fatal(err)
	}
	orig := session.Conn
	err = r.Set(t.Context(), []model.VarBind{{OID: root + ".2", Value: model.Value{Kind: model.Integer, Int: 2}}})
	if !errors.Is(err, ErrTransport) || sent != 1 || session.Retries != 3 || session.Conn != orig {
		t.Fatal(err, sent, session.Retries)
	}
}

func TestReader_ActiveCancellation(t *testing.T) {
	t.Parallel()
	session := localSession(t)
	session.Timeout = 10 * time.Second
	session.Retries = 2
	started := make(chan struct{}, 1)
	session.OnSent = func(*gosnmp.GoSNMP) { started <- struct{}{} }
	orig, saved := session.Conn, session.Context
	r, err := Wrap(session, 5)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { _, err := r.Read(ctx, root); done <- err }()
	select {
	case <-started:
	case err := <-done:
		t.Fatalf("failed before I/O: %v", err)
	case <-time.After(3 * time.Second):
		cancel()
		<-done
		t.Fatal("request did not start")
	}
	waiter, stop := context.WithCancel(t.Context())
	stop()
	if _, err := r.Read(waiter, root); !errors.Is(err, context.Canceled) {
		t.Errorf("gate wait: %v", err)
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		orig.SetDeadline(time.Now())
		<-done
		t.Fatal("cancellation did not unblock the read")
	}
	if session.Conn != orig || session.Context != saved || session.Retries != 2 {
		t.Fatal("session not restored")
	}
}

func localSession(t *testing.T) *gosnmp.GoSNMP {
	t.Helper()
	server, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { server.Close() })
	addr, ok := server.LocalAddr().(*net.UDPAddr)
	if !ok {
		t.Fatal("expected UDP")
	}
	session := &gosnmp.GoSNMP{Target: "127.0.0.1", Port: uint16(addr.Port), Version: gosnmp.Version2c, Community: "fixture", Timeout: time.Second, Context: t.Context()}
	if err := session.Connect(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { session.Close() })
	return session
}

func TestSetOnceReservation(t *testing.T) {
	t.Parallel()
	session := localSession(t)
	session.Timeout = 50 * time.Millisecond
	session.Retries = 3
	sent := 0
	session.OnSent = func(*gosnmp.GoSNMP) { sent++ }
	r, err := New(session, Limits{Rows: 5, Requests: 2}, true)
	if err != nil {
		t.Fatal(err)
	}
	packet := []model.VarBind{{OID: root + ".2", Value: model.Value{Kind: model.Integer, Int: 2}}}
	ctx := r.WithBudget(t.Context())
	for _, tc := range []struct {
		reserve   int
		attempted bool
		expected  error
		sent      int
	}{
		{0, false, model.ErrMalformed, 0},
		{2, false, ErrBudgetExceeded, 0},
		{1, true, ErrTransport, 1},
		{1, false, ErrBudgetExceeded, 1},
	} {
		result, err := r.SetOnce(ctx, packet, tc.reserve)
		if !errors.Is(err, tc.expected) || result.Attempted() != tc.attempted || sent != tc.sent {
			t.Fatalf("reservation %d: attempted=%v, sent=%d, err=%v", tc.reserve, result.Attempted(), sent, err)
		}
	}
}
