package driver

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"

	"github.com/gosnmp/gosnmp"

	"github.com/gatework/snmp/internal/protocol"
)

// Version selects a transport protocol version.
type Version = protocol.Version

// Config configures a single managed target.
type Config = protocol.Config

// V3Config selects the SNMPv3 context and security parameters.
type V3Config = protocol.V3Config

// Supported SNMP versions. Dial defaults to Version2c.
const (
	Version1  = protocol.Version1
	Version2c = protocol.Version2c
	Version3  = protocol.Version3
)

var (
	// ErrBudgetExceeded indicates a row, request or response byte limit.
	ErrBudgetExceeded = protocol.ErrBudgetExceeded
	// ErrTransport indicates an I/O or protocol session failure.
	ErrTransport = protocol.ErrTransport
)

// Dial opens a UDP socket owned by the returned client. The caller must close
// the client. Dial does not contact the SNMP agent or verify credentials.
// The supplied context governs dialing. Each subsequent call uses its own context.
func Dial(ctx context.Context, cfg Config) (*Client, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	session, err := protocol.NewSession(ctx, cfg)
	if err != nil {
		return nil, err
	}
	if err := session.Connect(); err != nil {
		if ctx.Err() != nil {
			err = ctx.Err()
		} else {
			err = fmt.Errorf("snmp: dial: %w", ErrTransport)
		}
		return nil, errors.Join(err, session.Close())
	}
	// Avoid retaining request-scoped values for the lifetime of a client.
	session.Context = nil
	if err := ctx.Err(); err != nil {
		return nil, errors.Join(err, session.Close())
	}
	if cfg.MaxRows == 0 {
		cfg.MaxRows = 50000
	}
	limits := protocol.Limits{Rows: cfg.MaxRows, Requests: cfg.MaxRequests, Bytes: cfg.MaxBytes}
	r, err := protocol.New(session, limits, cfg.AllowWrite)
	if err != nil {
		return nil, errors.Join(err, session.Close())
	}
	client, err := New(r)
	if err != nil {
		return nil, errors.Join(err, session.Close())
	}
	client.closeFn = session.Close
	client.target = net.JoinHostPort(session.Target, strconv.Itoa(int(session.Port)))
	client.bindTransport(session, cfg.ContextID)
	if cfg.AllowWrite {
		client.writer = r
	}
	return client, nil
}

// Wrap borrows an already connected GoSNMP session for read-only use. Provide
// a positive per-column row limit. Use the session exclusively through this
// client until Close returns, then close or reuse it independently.
func Wrap(session *gosnmp.GoSNMP, maxRows int) (*Client, error) {
	r, err := protocol.Wrap(session, maxRows)
	if err != nil {
		return nil, err
	}
	client, err := New(r)
	if err == nil {
		client.bindTransport(session, "")
	}
	return client, err
}

// The protocol adapter has already validated the session version. The v3
// default context is an explicit empty name, whereas a v1/v2c ID is optional.
func (c *Client) bindTransport(session *gosnmp.GoSNMP, contextID string) {
	switch session.Version {
	case gosnmp.Version1:
		c.version, c.scope = Version1, contextID
	case gosnmp.Version2c:
		c.version, c.scope = Version2c, contextID
	case gosnmp.Version3:
		c.version, c.scope = Version3, session.ContextName
	}
}
