package driver

import (
	"context"
	"fmt"

	"github.com/gatework/snmp/internal/query"
	"github.com/gatework/snmp/internal/switching"
)

const (
	ciscoSTP             = "CISCO-STP-EXTENSIONS-MIB::stpx"
	rootGuard     Symbol = ciscoSTP + "RootGuardConfigEnabled"
	loopGuard     Symbol = ciscoSTP + "LoopGuardConfigEnabled"
	guardMode     Symbol = ciscoSTP + "FastStartPortBpduGuardMode"
	filterMode    Symbol = ciscoSTP + "FastStartPortBpduFilterMode"
	guardDefault  Symbol = ciscoSTP + "FastStartBpduGuardEnable"
	filterDefault Symbol = ciscoSTP + "FastStartBpduFilterEnable"
)

// Protection observes independent protection tables. It need not walk an
// STP state table, which may represent a different instance or component.
func (c *Client) Protection(ctx context.Context) (Sample[[]switching.Protection], error) {
	ctx = c.operation(ctx)
	if err := c.CheckOpen(ctx); err != nil {
		return Sample[[]switching.Protection]{}, err
	}
	if !c.strategy(ctx).switching.STPProtection {
		return Sample[[]switching.Protection]{Completion: Unsupported}, ErrUnsupported
	}
	t := &projection{reader: c.reader, columns: make(map[Symbol]Sample[map[Index]Field[Value]])}
	keys := make(map[Index]struct{})
	for _, sym := range []Symbol{rootGuard, loopGuard, guardMode, filterMode} {
		c.loadNative(ctx, t, sym)
		col := t.columns[sym]
		if t.primary == "" || t.columns[t.primary].Completion == Unsupported {
			t.primary = sym
			t.observed = col.ObservedAt
		}
		for k := range col.Data {
			keys[k] = struct{}{}
		}
	}
	if len(keys) > 0 {
		c.loadNative(ctx, t, dot1dBasePortIfIndex)
	}
	guard := t.inherited(ctx, guardMode, guardDefault)
	filter := t.inherited(ctx, filterMode, filterDefault)
	rows := make([]switching.Protection, 0, len(keys))
	for _, k := range SortedIndices(keys) {
		p, err := ParseIfIndex(k)
		if err != nil || p > 65535 {
			t.invalid(t.primary, k)
			continue
		}
		rows = append(rows, switching.Protection{
			Port: BridgePort(p), Interface: t.bridgeInterface(k),
			RootGuard: cell(t, rootGuard, k, securityTruth), LoopGuard: cell(t, loopGuard, k, securityTruth),
			BPDUGuard:  switching.Policy(cell(t, guardMode, k, decodeBPDUMode), guard),
			BPDUFilter: switching.Policy(cell(t, filterMode, k, decodeBPDUMode), filter),
		})
	}
	return finishProjection(t, rows)
}

func decodeBPDUMode(v Value) (switching.BPDUMode, error) {
	n, err := unsigned32(v)
	if err != nil || n < 1 || n > 3 {
		return 0, ErrMalformed
	}
	return switching.BPDUMode(n), nil
}

// Read the global setting once and only when an observed port inherits it.
func (t *projection) inherited(ctx context.Context, mode, global Symbol) Field[bool] {
	for k := range t.columns[mode].Data {
		if cell(t, mode, k, decodeBPDUMode).Value != switching.BPDUDefault {
			continue
		}
		value, err := query.Get(ctx, t.reader, t.directory(), query.Scalar[bool]{Symbol: global, Decode: securityTruth})
		if err != nil {
			t.issues = append(t.issues, fmt.Errorf("%s: %w", global, err))
		}
		return value
	}
	return Field[bool]{}
}
