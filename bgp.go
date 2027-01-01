package snmp

import (
	"context"

	"github.com/gatework/snmp/internal/routing"
)

// BGPPeer is an observed BGP session. Source and Index identify its state
// cell. EstablishedTime measures time in Established or since leaving it.
type BGPPeer = routing.BGPPeer

// BGPState is the observed state of the BGP finite state machine.
type BGPState = routing.BGPState

// BGP session states in wire order.
const (
	BGPIdle        = routing.BGPIdle
	BGPConnect     = routing.BGPConnect
	BGPActive      = routing.BGPActive
	BGPOpenSent    = routing.BGPOpenSent
	BGPOpenConfirm = routing.BGPOpenConfirm
	BGPEstablished = routing.BGPEstablished
)

// BGPAdminStatus describes the desired session state.
type BGPAdminStatus = routing.BGPAdminStatus

// Administrative states observed on the peer.
const (
	BGPStop  = routing.BGPStop
	BGPStart = routing.BGPStart
)

// BGPNotification retains the last reported code and subcode.
type BGPNotification = routing.BGPNotification

// BGPPeers reads BGP4-MIB IPv4 peers in numeric index order. Cisco routing
// views prefer the dual-stack cbgpPeer2Table and fall back only after an
// unsupported or complete empty state walk. Partial results retain evidence.
func (r Routing) BGPPeers(ctx context.Context) (Sample[[]BGPPeer], error) {
	return r.d.engine.BGPPeers(ctx)
}
