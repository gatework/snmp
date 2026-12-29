package model

import "net"

// Inventory separates the authoritative chassis serial from vendor candidates.
type Inventory struct {
	Vendor, OS                              string
	Model, Version, Serial, SerialCandidate Field[string]
	MAC                                     Field[net.HardwareAddr]
}
