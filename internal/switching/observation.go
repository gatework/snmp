// Package switching defines typed observations for one management scope.
package switching

import (
	"github.com/gatework/snmp/internal/model"
)

// ServiceBinding describes a VNI or I-SID. A zero interface identifies a VLAN-wide binding.
type ServiceBinding struct {
	Key                 model.Index
	Source              model.Symbol
	Instance, VNI, VLAN uint32
	ISID                uint32
	Interface           model.IfIndex
}
