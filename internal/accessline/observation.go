// Package accessline defines typed observations for one management scope.
package accessline

import (
	"net/netip"

	"github.com/gatework/snmp/internal/model"
)

// ADSLChannel associates central (ATUC) and remote (ATUR) values by ifIndex.
type ADSLChannel struct {
	Index model.IfIndex
	ATUC  ADSLStats
	ATUR  ADSLStats
}

// ADSLStats records one transceiver's channel counters. Current and
// previous transmit rates are in bits per second. Fast channels need not
// report interleave delay.
type ADSLStats struct {
	InterleaveDelayMS model.Field[uint32]
	CurrentTxBPS      model.Field[uint32]
	PreviousTxBPS     model.Field[uint32]
	CRCBlockBytes     model.Field[uint32]
}

// DOCSISHeadend retains independent observations. A registration ID and
// a legacy status index are separate namespaces even when numerically equal.
type DOCSISHeadend struct {
	Modems        model.Sample[[]DOCSISModemStatus]
	Registrations model.Sample[[]DOCSISRegistration]
}

// DOCSISRegistration is a DOCS-IF3-MIB registration row. MACDomain
// can be a reported zero when the CMTS has no assigned interface.
type DOCSISRegistration struct {
	ID        uint32
	MACDomain model.Field[model.IfIndex]
}

// DOCSISModemStatus is an entry in DOCS-IF-MIB's CMTS status table.
// Channel index zero is a reported unknown interface. AddressType 0 with
// an empty address is a legitimate modem without an assigned address.
type DOCSISModemStatus struct {
	Index                uint32
	AddressType          model.Field[uint32]
	Address              model.Field[netip.Addr]
	Zone                 uint32
	DNSName              model.Field[string]
	Downstream, Upstream model.Field[model.IfIndex]
}
