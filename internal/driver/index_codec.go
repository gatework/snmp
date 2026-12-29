package driver

import "github.com/gatework/snmp/internal/indexcodec"

// IndexPart is a named SMI INDEX component. Octet strings preserve exact
// bytes. Internet address families and any zone suffixes remain distinct.
type IndexPart = indexcodec.Part
