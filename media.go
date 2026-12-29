package snmp

import (
	"context"

	"github.com/gatework/snmp/internal/ports"
)

// MAUIndex is the number of a medium attachment unit within an interface.
type MAUIndex = ports.MAUIndex

// MediaKey identifies a single medium attachment unit on an interface.
type MediaKey = ports.MediaKey

// MediaType describes the wire type, nominal speed in bit/s and duplex.
type MediaType = ports.MediaType

// Media reports configured and active medium characteristics independently.
type Media = ports.Media

// Media returns one row per MAU, including every MAU on multi-media ports.
func (p Ports) Media(ctx context.Context) (Sample[[]Media], error) {
	return p.d.engine.Media(ctx)
}

// StackLink relates an upper interface to one lower interface.
type StackLink = ports.StackLink

// Stack returns active higher-to-lower IF-MIB relationships in index order.
func (p Ports) Stack(ctx context.Context) (Sample[[]StackLink], error) {
	return p.d.engine.Stack(ctx)
}
