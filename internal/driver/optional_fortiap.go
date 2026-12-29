package driver

import (
	"net"
	"regexp"
	"strings"

	"github.com/gatework/snmp/internal/capability"
	"github.com/gatework/snmp/internal/catalog"
)

var (
	fortiModel   = regexp.MustCompile(`^(\S+?)-v`)
	fortiVersion = regexp.MustCompile(`^\S+?-v(\S+)$`)
)

type fortiAP struct {
	inputs map[string]sourceData
	ports  map[string]Index
	radios map[Index]Index
}

func (f *fortiAP) inventory() Inventory {
	raw := f.inputs["fap_version"].Scalar
	serial := f.inputs["fap_serial"].Scalar
	data := Inventory{
		Version:         Field[string]{State: raw.State, Value: raw.Value.Text},
		SerialCandidate: Field[string]{State: serial.State, Value: serial.Value.Text},
	}
	if m := fortiVersion.FindStringSubmatch(raw.Value.Text); m != nil {
		data.Version.Value = m[1]
	}
	if m := fortiModel.FindStringSubmatch(raw.Value.Text); m != nil {
		data.Model = Field[string]{State: Present, Value: m[1]}
	} else if id := f.inputs["id"].Scalar; id.State == Present {
		if model, ok := catalog.Product(id.Value.Text); ok {
			data.Model = Field[string]{State: Present, Value: model}
		} else {
			data.Model.State = Absent
		}
	} else {
		data.Model.State = id.State
	}
	return data
}

// Radio IDs do not refer to ifIndex. The only correspondence is an exact
// wifi<R> name. Repeated descriptions are ambiguous.
func (f *fortiAP) mapRadios() {
	f.ports = make(map[string]Index)
	f.radios = make(map[Index]Index)
	desc := f.inputs["i_description"].Rows
	for _, idx := range SortedIndices(desc) {
		name := desc[idx].Value.Text
		if desc[idx].State == Present {
			if _, duplicate := f.ports[name]; duplicate {
				f.ports[name] = ""
			} else {
				f.ports[name] = idx
			}
		}
	}
	for radio := range f.inputs["fap_radio_channel"].Rows {
		if id := f.ports["wifi"+string(radio)]; id != "" {
			f.radios[radio] = id
		}
	}
}

func (f *fortiAP) ssids(rows componentFields) {
	for idx := range f.inputs["fap_vap_ssid"].Rows {
		radio, wlan, ok := strings.Cut(string(idx), ".")
		id := f.radios[Index(radio)]
		if !ok || id == "" {
			continue
		}
		k := id + "." + Index(wlan)
		port := f.ports["wlan"+radio+wlan]
		mac := f.inputs["i_mac"].Rows[port]
		if port != "" && componentOr(mac, "") != "" {
			rows[k] = mac
		}
	}
}

type fortiStation struct {
	slot uint32
	wlan Index
	port Index
	mac  net.HardwareAddr
}

func (f *fortiAP) station(idx Index) (fortiStation, bool) {
	parts, ok := capability.Arcs(string(idx))
	if !ok || len(parts) < 8 {
		return fortiStation{}, false
	}
	octets := parts[2:]
	if len(octets) == 7 && octets[0] == 6 {
		octets = octets[1:]
	}
	if len(octets) != 6 {
		return fortiStation{}, false
	}
	mac, ok := capability.Bytes(octets)
	return fortiStation{slot: parts[0], wlan: numberKey(parts[1]), port: f.radios[numberKey(parts[0])], mac: mac}, ok
}
