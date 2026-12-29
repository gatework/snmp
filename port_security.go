package snmp

import (
	"context"

	"github.com/gatework/snmp/internal/ports"
)

// PortAuthorization groups the distinct authorized VLANs of an interface.
type PortAuthorization = ports.Authorization

// PortSecurity contains Cisco interface security configuration and counters.
type PortSecurity = ports.PortSecurity

// ErrorDisabledPort identifies an error-disabled interface or interface VLAN.
type ErrorDisabledPort = ports.ErrorDisabledPort

// AuthorizedVLANs groups Cisco Authentication Framework sessions by ifIndex.
// VLAN zero means no applied assignment and is omitted. These observations
// are independent of configured VLAN membership and 802.1X port status.
func (p Ports) AuthorizedVLANs(ctx context.Context) (Sample[[]PortAuthorization], error) {
	return p.d.engine.AuthorizedVLANs(ctx)
}

// Security reads CISCO-PORT-SECURITY-MIB for drivers that expose that table.
// Status and ViolationAction retain the MIB's numeric enumeration values.
func (p Ports) Security(ctx context.Context) (Sample[[]PortSecurity], error) {
	return p.d.engine.PortSecurity(ctx)
}

// ErrorDisabled returns every observed Cisco error-disable cause. A VLAN of
// zero applies to the entire interface. Separate VLANs retain separate rows.
func (p Ports) ErrorDisabled(ctx context.Context) (Sample[[]ErrorDisabledPort], error) {
	return p.d.engine.ErrorDisabled(ctx)
}

// AuthorizationSession preserves an opaque session ID and its own VLAN assignment.
type AuthorizationSession = ports.AuthorizationSession

// AuthorizationSessions reports individual assignments without collapsing
// simultaneous sessions or filtering sessions with VLAN zero.
func (p Ports) AuthorizationSessions(ctx context.Context) (Sample[[]AuthorizationSession], error) {
	return p.d.engine.AuthorizationSessions(ctx)
}
