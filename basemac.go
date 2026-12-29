package snmp

import (
	"context"
	"net"
)

// BaseMAC returns the device address selected by the discovered driver.
// Absent means the agent returned no address. Unsupported means there is
// no verified selection rule for this device. A non-MAC chassis ID is Invalid.
func (d *Device) BaseMAC(ctx context.Context) (Sample[Field[net.HardwareAddr]], error) {
	return d.engine.BaseMAC(ctx)
}
