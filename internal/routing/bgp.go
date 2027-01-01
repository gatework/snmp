package routing

import (
	"net/netip"
	"strconv"
	"time"

	"github.com/gatework/snmp/internal/model"
)

// BGPState is the observed finite state of a BGP session.
type BGPState uint8

// Both BGP4-MIB and CISCO-BGP4-MIB use these state values.
const (
	BGPIdle BGPState = iota + 1
	BGPConnect
	BGPActive
	BGPOpenSent
	BGPOpenConfirm
	BGPEstablished
)

// String returns the MIB label or the unknown numeric value.
func (s BGPState) String() string {
	labels := [...]string{"", "idle", "connect", "active", "opensent", "openconfirm", "established"}
	if s >= BGPIdle && s <= BGPEstablished {
		return labels[s]
	}
	return strconv.Itoa(int(s))
}

// BGPAdminStatus is the desired state of the session.
type BGPAdminStatus uint8

// Administrative stop and start are independent of the observed BGP state.
const (
	BGPStop BGPAdminStatus = iota + 1
	BGPStart
)

// BGPNotification retains the two octets of the last error.
// A present zero pair means the agent reports no error.
type BGPNotification struct {
	Code, Subcode uint8
}

// BGPPeer is one adjacency in a single management context. The remote
// address is decoded from the complete state column index. Identifier is
// the remote BGP Identifier, an IPv4 value even for IPv6 sessions.
type BGPPeer struct {
	Scope         string
	Source        model.Symbol
	Index         model.Index
	RemoteAddress InetAddress
	LocalAddress  model.Field[InetAddress]
	RemoteAS      model.Field[uint32]
	Identifier    model.Field[netip.Addr]
	AdminStatus   model.Field[BGPAdminStatus]
	State         model.Field[BGPState]
	// EstablishedTime measures time in Established, or time since leaving it.
	EstablishedTime model.Field[time.Duration]
	LastError       model.Field[BGPNotification]
}
