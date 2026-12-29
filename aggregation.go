package snmp

import (
	"context"

	"github.com/gatework/snmp/internal/switching"
)

// Aggregation pairs link groups with their multi-chassis domains.
type Aggregation = switching.Aggregation

// LAG is one local link aggregation group indexed by interface.
type LAG = switching.LAG

// LAGPartner is the LACP system identifier and operational key.
type LAGPartner = switching.LAGPartner

// MultiChassis associates a local aggregation group with its peer domain.
type MultiChassis = switching.MultiChassis

// MLAGDomain records peer status, role, system MAC and peer link.
type MLAGDomain = switching.MLAGDomain

// Aggregation reads group identities, members and peer domains in one observation.
func (s Switching) Aggregation(ctx context.Context) (Sample[Aggregation], error) {
	return s.d.engine.Aggregation(ctx)
}
