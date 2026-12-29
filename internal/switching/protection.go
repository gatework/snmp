package switching

import "github.com/gatework/snmp/internal/model"

// BPDUMode is the configured per-port fast-start policy.
type BPDUMode uint8

// Modes from CISCO-STP-EXTENSIONS-MIB.
const (
	BPDUEnable  BPDUMode = 1
	BPDUDisable BPDUMode = 2
	BPDUDefault BPDUMode = 3
)

// BPDUPolicy preserves the explicit override or inherited switch default.
// Effective is the resolved policy, not a measurement of received frames.
type BPDUPolicy struct {
	Configured model.Field[BPDUMode]
	Effective  model.Field[bool]
}

// Policy resolves inheritance without conflating an absent value and false.
func Policy(mode model.Field[BPDUMode], global model.Field[bool]) BPDUPolicy {
	p := BPDUPolicy{Configured: mode}
	if mode.State != model.Present {
		p.Effective.State = mode.State
		return p
	}
	switch mode.Value {
	case BPDUDefault:
		p.Effective = global
	case BPDUEnable, BPDUDisable:
		p.Effective = model.Field[bool]{State: model.Present, Value: mode.Value == BPDUEnable}
	default:
		p.Configured.State, p.Effective.State = model.Invalid, model.Invalid
	}
	return p
}

// Protection records STP protection settings by bridge port. Interface is
// populated only when the bridge explicitly maps the port to an ifIndex.
type Protection struct {
	Port                  model.BridgePort
	Interface             model.Field[model.IfIndex]
	RootGuard, LoopGuard  model.Field[bool]
	BPDUGuard, BPDUFilter BPDUPolicy
}
