package snmp

import (
	"context"
	"net/netip"
)

// RootAddress selects a management address from device observations. For an
// inferred address, supply independently confirmed IPv4 candidates. No
// candidate becomes an SNMP target. Directly reported addresses need no list.
func (r Routing) RootAddress(ctx context.Context, confirmed ...netip.Addr) (Field[netip.Addr], error) {
	return r.d.engine.RootAddress(ctx, confirmed...)
}
