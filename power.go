package snmp

import (
	"context"

	"github.com/gatework/snmp/internal/ports"
)

// PowerBudget reports one PSE power budget in milliwatts at its native group,
// slot or unit index. A chassis scalar has key "0". Status follows pethMainPseOperStatus.
type PowerBudget = ports.PowerBudget

// PowerBudgets reads PoE budgets independently of per-port measurements.
// Sum once per supply. Static reservations can exceed actual consumption.
func (p Ports) PowerBudgets(ctx context.Context) (Sample[[]PowerBudget], error) {
	return p.d.engine.PowerBudgets(ctx)
}
