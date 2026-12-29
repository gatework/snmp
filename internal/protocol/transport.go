package protocol

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"time"

	"github.com/gosnmp/gosnmp"

	"github.com/gatework/snmp/internal/model"
)

var errReportRejected = fmt.Errorf("%w: %w", ErrTransport, ErrProtocolRejected)

// WithBudget shares the per-operation request and response limits across
// subqueries. A collection additionally limits all participating readers.
func (r *Reader) WithBudget(ctx context.Context) context.Context {
	key := budgetKey{r}
	if ctx.Value(key) != nil {
		return ctx
	}
	return context.WithValue(ctx, key, r.newBudget(ctx))
}

func (r *Reader) fetch(ctx context.Context, op gosnmp.PDUType, oid model.OID, n uint32) (*gosnmp.SnmpPacket, error) {
	names := []string{"." + string(oid)}
	return r.exchange(ctx, nil, func(s *gosnmp.GoSNMP) (*gosnmp.SnmpPacket, error) {
		switch op {
		case gosnmp.GetRequest:
			return s.Get(names)
		case gosnmp.GetNextRequest:
			return s.GetNext(names)
		case gosnmp.GetBulkRequest:
			return s.GetBulk(names, 0, n)
		case gosnmp.Sequence, gosnmp.GetResponse, gosnmp.SetRequest, gosnmp.Trap, gosnmp.InformRequest, gosnmp.SNMPv2Trap, gosnmp.Report:
			return nil, model.ErrUnsupported
		}
		return nil, model.ErrMalformed
	})
}

// The socket wrapper sees all writes, including retries and v3 discovery.
// It is only installed during the synchronous call, while we hold the gate.
//
//nolint:contextcheck // Restore the borrowed session context after using the caller context for all I/O.
func (r *Reader) exchange(ctx context.Context, attempt *SetAttempt, send func(*gosnmp.GoSNMP) (*gosnmp.SnmpPacket, error)) (*gosnmp.SnmpPacket, error) {
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case r.gate <- struct{}{}:
	}
	defer func() { <-r.gate }()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s := r.session
	if s.Conn == nil {
		return nil, net.ErrClosed
	}
	b, ok := ctx.Value(budgetKey{r}).(*budget)
	if !ok {
		return nil, model.ErrMalformed
	}
	remaining := b.requests
	if b.shared != nil {
		remaining = min(remaining, b.shared.remaining())
	}
	if remaining <= 0 || b.bytes <= 0 || (attempt != nil && remaining <= attempt.remaining) {
		return nil, exhausted()
	}
	conn, savedCtx, retries := s.Conn, s.Context, s.Retries
	wire := &wireConn{Conn: conn, check: ctx.Err, budget: b, attempt: attempt}
	s.Context = ctx
	s.Conn = wire
	if pc, ok := conn.(net.PacketConn); ok {
		s.Conn = &packetConn{wireConn: wire, packet: pc}
	}
	if attempt != nil {
		s.Retries = 0
	} else {
		s.Retries = min(retries, remaining-1)
	}
	defer func() { s.Conn, s.Context, s.Retries = conn, savedCtx, retries }()
	stop := interruptOnCancel(ctx, conn)
	defer stop()
	p, err := send(s)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if wire.failure != nil {
		return nil, wire.failure
	}
	if err != nil {
		// The library may replace a socket timeout with an exhaustion
		// sentinel. Exhaustion by itself does not establish a timeout.
		if wire.timeout && errors.Is(err, gosnmp.ErrMaxRetriesExceeded) {
			return nil, ErrRequestTimeout
		}
		return nil, transportError(err)
	}
	if p == nil || p.Version != s.Version || !sameScope(s, p) {
		return nil, model.ErrMalformed
	}
	// After one synchronization attempt GoSNMP can return a second
	// Report as a packet, without a corresponding library error.
	if p.Version == gosnmp.Version3 && p.PDUType == gosnmp.Report && len(p.Variables) == 1 {
		return nil, errReportRejected
	}
	return p, nil
}

func sameScope(s *gosnmp.GoSNMP, p *gosnmp.SnmpPacket) bool {
	if s.Version != gosnmp.Version3 {
		return p.Community == s.Community
	}
	user, ok := s.SecurityParameters.(*gosnmp.UsmSecurityParameters)
	if !ok || user == nil {
		return false
	}
	peer, ok := p.SecurityParameters.(*gosnmp.UsmSecurityParameters)
	return ok && peer != nil && peer.UserName == user.UserName &&
		peer.AuthoritativeEngineID == user.AuthoritativeEngineID &&
		p.ContextName == s.ContextName && p.ContextEngineID == s.ContextEngineID &&
		p.SecurityModel == s.SecurityModel && p.MsgFlags&gosnmp.AuthPriv == s.MsgFlags&gosnmp.AuthPriv
}

// GoSNMP may return parsing diagnostics containing raw wire data. Only
// explicitly safe, actionable categories cross the adapter boundary.
func transportError(err error) error {
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return context.DeadlineExceeded
	case errors.Is(err, context.Canceled):
		return context.Canceled
	case errors.Is(err, net.ErrClosed):
		return net.ErrClosed
	case isReportError(err):
		return errReportRejected
	case isTimeout(err):
		return ErrRequestTimeout
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return ErrTransport
	default:
		return errSession
	}
}

// GoSNMP handles engine discovery and time synchronization inside send.
// Only errors that survive that exchange are terminal here.
func isReportError(err error) bool {
	for _, category := range [...]error{
		gosnmp.ErrUnknownSecurityLevel, gosnmp.ErrUnknownUsername, gosnmp.ErrWrongDigest,
		gosnmp.ErrDecryption, gosnmp.ErrUnknownSecurityModels, gosnmp.ErrInvalidMsgs,
		gosnmp.ErrUnknownPDUHandlers, gosnmp.ErrUnknownReportPDU, gosnmp.ErrNotInTimeWindow,
		gosnmp.ErrUnknownEngineID,
	} {
		if errors.Is(err, category) {
			return true
		}
	}
	return false
}

func isTimeout(err error) bool {
	e, ok := errors.AsType[net.Error](err)
	return ok && e.Timeout()
}

// Synchronize with any racing callback before another request sets deadlines.
func interruptOnCancel(ctx context.Context, conn net.Conn) func() {
	done := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		defer close(done)
		_ = conn.SetDeadline(time.Now())
	})
	return func() {
		if !stop() {
			<-done
		}
	}
}

func exhausted() error { return errors.Join(model.ErrIncomplete, ErrBudgetExceeded) }

type budgetKey struct{ reader *Reader }
type budget struct {
	requests int
	bytes    int64
	shared   *collectionBudget
}

type wireConn struct {
	net.Conn
	check   func() error
	budget  *budget
	attempt *SetAttempt
	failure error
	timeout bool
}

func (c *wireConn) SetDeadline(t time.Time) error {
	if err := c.Conn.SetDeadline(t); err != nil {
		return err
	}
	// Cancellation can race a GoSNMP deadline update. Do not enter a new
	// blocking call if the deadline has already been interrupted.
	return c.check()
}

func (c *wireConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	return c.received(n, err)
}

func (c *wireConn) Write(p []byte) (int, error) {
	if err := c.beforeSend(); err != nil {
		return 0, err
	}
	n, err := c.Conn.Write(p)
	c.timeout = isTimeout(err)
	return n, err
}

func (c *wireConn) beforeSend() error {
	if err := c.check(); err != nil {
		return err
	}
	if c.attempt != nil && c.attempt.attempted {
		// GoSNMP can resubmit a v3 PDU after a Report even with Retries=0.
		c.failure = fmt.Errorf("protocol: SET retransmission refused: %w", model.ErrIncomplete)
	} else if c.failure == nil && (c.budget.requests <= 0 || c.budget.bytes <= 0 || c.budget.shared != nil && !c.budget.shared.take()) {
		c.failure = exhausted()
	}
	if c.failure != nil {
		return c.failure
	}
	c.budget.requests--
	if c.attempt != nil {
		c.attempt.attempted = true
	}
	return nil
}

func (c *wireConn) received(n int, err error) (int, error) {
	c.timeout = isTimeout(err)
	c.budget.bytes -= int64(n)
	if c.budget.shared != nil && !c.budget.shared.receive(n) || c.budget.bytes < 0 {
		c.failure = exhausted()
		return 0, c.failure
	}
	if errors.Is(err, io.EOF) {
		// Keep ownership with the caller. A bare EOF makes GoSNMP reconnect
		// a borrowed TCP socket outside the operation's wire limits.
		return n, fmt.Errorf("protocol: stream ended: %w", io.EOF)
	}
	return n, err
}

// Preserve net.PacketConn for callers using unconnected UDP.
type packetConn struct {
	*wireConn
	packet net.PacketConn
}

func (c *packetConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if err := c.beforeSend(); err != nil {
		return 0, err
	}
	n, err := c.packet.WriteTo(p, addr)
	c.timeout = isTimeout(err)
	return n, err
}

func (c *packetConn) ReadFrom(p []byte) (int, net.Addr, error) {
	n, addr, err := c.packet.ReadFrom(p)
	n, err = c.received(n, err)
	return n, addr, err
}
