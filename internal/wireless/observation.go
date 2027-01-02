// Package wireless defines typed observations for one management scope.
package wireless

import (
	"net"
	"net/netip"

	"github.com/gatework/snmp/internal/model"
)

// SSID retains the original network index. The interface, AP, BSSID and
// network slot are independent identifiers and may be unavailable.
type SSID struct {
	Key       model.Index
	Source    model.Symbol
	Name      model.Field[[]byte]
	Interface model.Field[model.IfIndex]
	AP, BSSID model.Field[net.HardwareAddr]
	Slot      model.Field[uint32]
}

// Radio is an IEEE802dot11 interface or a controller-managed AP radio.
// Channel preserves vendor suffixes such as bandwidth and channel modifiers.
type Radio struct {
	Key                          model.Index
	Source                       model.Symbol
	Interface                    model.Field[model.IfIndex]
	AP                           model.Field[net.HardwareAddr]
	Slot                         model.Field[uint32]
	Name, Model, Serial, Channel model.Field[string]
	Address                      model.Field[netip.Addr]
	DesiredSSID                  model.Field[[]byte]
}

// Association retains the original station row. Aruba controller rows
// include IP in the key and a station may have several simultaneous rows.
type Association struct {
	Key        model.Index
	Source     model.Symbol
	Station    net.HardwareAddr
	AP, BSSID  model.Field[net.HardwareAddr]
	Slot, VLAN model.Field[uint32]
	SSID       model.Field[[]byte]
	Address    model.Field[netip.Addr]
}

// Address keeps AP and client rows separate even when they have the
// same MAC index. On some controllers the index also includes the IP address.
type Address struct {
	Key         model.Index
	Source      model.Symbol
	AccessPoint bool
	MAC         model.Field[net.HardwareAddr]
	Address     model.Field[netip.Addr]
}

// RadioLink retains the vendor peer key. The LigoWave remote-node table
// reports signal and noise in dBm. Tachyon reports raw power and SNR values
// without declaring their units. A field outside a device's MIB is Unknown.
type RadioLink struct {
	Key                               model.Index
	Source                            model.Symbol
	Peer                              model.Field[net.HardwareAddr]
	Interface                         model.Field[model.IfIndex]
	Associated                        model.Field[bool]
	TransmitBytes, ReceiveBytes       model.Field[uint64]
	SignalDBm, NoiseDBm               model.Field[int32]
	ReceivePower, SNR, DistanceMeters model.Field[int32]
}
