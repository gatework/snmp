package driver

import (
	"time"

	"github.com/gatework/snmp/internal/replay"
)

// Replay represents an immutable offline recording.
type Replay = replay.Replay

// NewReplay freezes records and explicit column coverage at the observation time.
func NewReplay(records []VarBind, scopes map[OID]Completion, at time.Time) (*Replay, error) {
	return replay.NewReplay(records, scopes, at)
}

// SortedIndices returns a new slice of keys in numeric suffix order.
func SortedIndices[T any](rows map[Index]T) []Index { return replay.SortedIndices(rows) }
