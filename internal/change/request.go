package change

import (
	"encoding/json"
	"math"

	"github.com/gatework/snmp/internal/model"
)

// Operation is a closed set of configuration intents in a v4 plan.
type Operation string

// Plan operations have stable domain names and no user-supplied OIDs.
const (
	Name        = "system.name"
	Contact     = "system.contact"
	Location    = "system.location"
	PortAlias   = "port.alias"
	PortName    = "port.name"
	PortAdmin   = "port.admin"
	PortSpeed   = "port.speed"
	PortDuplex  = "port.duplex"
	PortVLAN    = "port.vlan"
	PortPVID    = "port.pvid"
	NativeVLAN  = "port.native-vlan"
	TagVLAN     = "port.add-tagged"
	UntagVLAN   = "port.remove-tagged"
	CreateVLAN  = "vlan.create"
	DeleteVLAN  = "vlan.delete"
	VLANName    = "vlan.name"
	Power       = "power.pse"
	PortPower   = "power.interface"
	EntityAlias = "entity.alias"
	AssetID     = "entity.asset-id"
	CDP         = "cdp.admin"
	CDPInterval = "cdp.interval"
	CDPHoldTime = "cdp.hold-time"
)

// Request captures a reviewed intent. Interface always denotes an ifIndex.
// MAU zero requests unique resolution. Speed zero requests negotiation.
// Serialized values retain explicit false, zero speed and empty text.
type Request struct {
	Action    Operation      `json:"action"`
	Interface model.IfIndex  `json:"if_index,omitempty"`
	MAU       model.MAUIndex `json:"mau_index,omitempty"`
	VLAN      model.VLANID   `json:"vlan,omitempty"`
	Group     uint32         `json:"pse_group,omitempty"`
	Port      uint32         `json:"pse_port,omitempty"`
	Entity    uint32         `json:"entity,omitempty"`
	Mbps      uint32         `json:"mbps,omitempty"`
	Duplex    model.Duplex   `json:"duplex,omitempty"`
	Seconds   uint8          `json:"seconds,omitempty"`
	Text      string         `json:"text,omitempty"`
	Enabled   bool           `json:"enabled,omitempty"`
}

// MarshalJSON preserves meaningful zero values for human and machine review.
// Canonical parsing refuses envelopes that omit these values.
func (q Request) MarshalJSON() ([]byte, error) {
	type fields Request
	switch q.Action {
	case PortAdmin, PortPower, CDP, Power:
		return json.Marshal(struct {
			fields
			Enabled bool `json:"enabled"`
		}{fields(q), q.Enabled})
	case PortSpeed:
		return json.Marshal(struct {
			fields
			Mbps uint32 `json:"mbps"`
		}{fields(q), q.Mbps})
	case Name, Contact, Location, PortAlias, PortName, EntityAlias, AssetID, CreateVLAN, VLANName:
		return json.Marshal(struct {
			fields
			Text string `json:"text"`
		}{fields(q), q.Text})
	default:
		return json.Marshal(fields(q))
	}
}

func (q Request) portIndex() string { return decimal(int64(q.Interface)) }
func (q Request) vlanIndex() string { return decimal(int64(q.VLAN)) }

// valid rejects fields belonging to another intent, including when parsing
// a hand-edited envelope with a recomputed checksum.
func (q Request) valid() bool {
	validPort := q.Interface > 0 && q.Interface <= math.MaxInt32
	validVLAN := q.VLAN > 0 && q.VLAN <= 4094
	if !validText(q.Text, 255) {
		return false
	}
	switch q.Action {
	case Name, Contact, Location:
		return q == Request{Action: q.Action, Text: q.Text}
	case PortAlias, PortName:
		return validPort && q == Request{Action: q.Action, Interface: q.Interface, Text: q.Text}
	case PortAdmin, PortPower:
		return validPort && q == Request{Action: q.Action, Interface: q.Interface, Enabled: q.Enabled}
	case PortSpeed:
		return validPort && q.MAU <= math.MaxInt32 && q == Request{Action: q.Action, Interface: q.Interface, MAU: q.MAU, Mbps: q.Mbps}
	case PortDuplex:
		mode := q.Duplex == "auto" || q.Duplex == "half" || q.Duplex == "full"
		return validPort && mode && q.MAU <= math.MaxInt32 && q == Request{Action: q.Action, Interface: q.Interface, MAU: q.MAU, Duplex: q.Duplex}
	case PortVLAN, PortPVID, NativeVLAN, TagVLAN, UntagVLAN:
		return validPort && validVLAN && q == Request{Action: q.Action, Interface: q.Interface, VLAN: q.VLAN}
	case CreateVLAN, VLANName:
		return validVLAN && (q.Action != CreateVLAN || q.Text != "") && q == Request{Action: q.Action, VLAN: q.VLAN, Text: q.Text}
	case DeleteVLAN:
		return validVLAN && q == Request{Action: q.Action, VLAN: q.VLAN}
	case Power:
		return q.Group > 0 && q.Group <= math.MaxInt32 && q.Port > 0 && q.Port <= math.MaxInt32 && q == Request{Action: q.Action, Group: q.Group, Port: q.Port, Enabled: q.Enabled}
	case EntityAlias, AssetID:
		return q.Entity > 0 && q.Entity <= math.MaxInt32 && q == Request{Action: q.Action, Entity: q.Entity, Text: q.Text}
	case CDP:
		return q == Request{Action: q.Action, Enabled: q.Enabled}
	case CDPInterval:
		return q.Seconds >= 5 && q.Seconds <= 254 && q == Request{Action: q.Action, Seconds: q.Seconds}
	case CDPHoldTime:
		return q.Seconds >= 10 && q == Request{Action: q.Action, Seconds: q.Seconds}
	default:
		return false
	}
}

func (q Request) direct(r rule) (key, index string, value model.Value, err error) {
	key = r.Targets[0]
	value = octets([]byte(q.Text))
	switch q.Action {
	case PortAdmin, PortPower, CDP, Power:
		value = integer(2)
		if q.Enabled {
			value = integer(1)
		}
		if q.Action == Power {
			index = decimal(int64(q.Group)) + "." + decimal(int64(q.Port))
		} else if q.Action != CDP {
			index = q.portIndex()
		}
	case PortAlias, PortName:
		index = q.portIndex()
	case EntityAlias, AssetID:
		index = decimal(int64(q.Entity))
	case VLANName:
		index = q.vlanIndex()
		if key != rcVLANName && len(q.Text) > 32 {
			return "", "", model.Value{}, ErrInvalid
		}
	case CDPInterval, CDPHoldTime:
		value = integer(int64(q.Seconds))
	case Name, Location, Contact:
	default:
		return "", "", model.Value{}, model.ErrUnsupported
	}
	_, err = destination(key, index, value)
	return key, index, value, err
}
