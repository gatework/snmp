package snmp

import "github.com/gatework/snmp/internal/protocol"

var (
	// ErrRequestTimeout identifies a transport timeout during an individual
	// SNMP exchange. A caller's deadline returns context.DeadlineExceeded.
	ErrRequestTimeout = protocol.ErrRequestTimeout
	// ErrProtocolRejected identifies a negative PDU status or terminal report.
	// It does not indicate that an object or instance is absent.
	ErrProtocolRejected = protocol.ErrProtocolRejected
)
