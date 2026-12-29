package snmp

import (
	"context"

	"github.com/gatework/snmp/internal/switching"
)

// EdgePort records the operational edge flag and its bridge identity.
type EdgePort = switching.EdgePort

// EdgePorts reads CIST or RSTP edge state. An edge port can serve multiple endpoints.
func (s Switching) EdgePorts(ctx context.Context) (Sample[[]EdgePort], error) {
	return s.d.engine.EdgePorts(ctx)
}
