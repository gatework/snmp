package snmp

import (
	"context"

	"github.com/gatework/snmp/internal/wireless"
)

// RadioLink is one radio peer with its original vendor table key. The
// association and counter fields describe this link, not a bridge FDB entry.
type RadioLink = wireless.RadioLink

// Links reads the peer table on a discovered LigoWave or Tachyon device.
func (o Wireless) Links(ctx context.Context) (Sample[[]RadioLink], error) {
	return o.d.engine.RadioLinks(ctx)
}
