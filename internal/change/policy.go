package change

import (
	"encoding/json"
	"strings"
	"sync"

	"github.com/gatework/snmp/internal/mib"
)

var policies = sync.OnceValue(func() map[string]grants {
	dst := make(map[string]grants)
	ciscoPolicies(dst)
	vendorPolicies(dst)
	register(dst, []string{
		"airespace", "layer1", "layer1.allied", "layer1.asante",
		"layer1.cyclades", "layer2.centillion", "layer7", "layer7.apc",
		"layer7.arbor", "layer7.gigamon", "layer7.hwgroup", "layer7.kemp",
		"layer7.liebert", "layer7.neoteris", "layer7.netscaler", "layer7.synology",
		"standard",
	}, system)
	register(dst, []string{
		"layer7.ciscoips", "layer7.qnap",
	}, system, entities)
	register(dst, []string{
		"docsiscm", "layer2", "layer2.3com", "layer2.adtran",
		"layer2.aerohive", "layer2.allied", "layer2.atmedia", "layer2.exinda",
		"layer2.fortiap", "layer2.hirschmann", "layer2.hpvc", "layer2.kentrox",
		"layer2.ligowave", "layer2.microsens", "layer2.n2270", "layer2.nap222x",
		"layer2.netgear", "layer2.nexans", "layer2.nwss2300", "layer2.orinoco",
		"layer2.ruckusap", "layer2.sixnet", "layer2.trapeze", "layer2.ubiquiti",
		"layer2.zyxel_dslam", "layer3", "layer3.aironet", "layer3.alcatellucent",
		"layer3.alteonad", "layer3.altiga", "layer3.aruba", "layer3.arubacx",
		"layer3.arubainstant", "layer3.bayrs", "layer3.bluecoatsg", "layer3.c1300",
		"layer3.cambium", "layer3.checkpoint", "layer3.ciscoasa", "layer3.ciscofwsm",
		"layer3.contivity", "layer3.cumulus", "layer3.dell", "layer3.dlink",
		"layer3.edgeswitch", "layer3.erx", "layer3.extremewing", "layer3.f5",
		"layer3.f5os", "layer3.force10", "layer3.fortinet", "layer3.genua",
		"layer3.hp9300", "layer3.ibmgbtor", "layer3.juniper", "layer3.lancom",
		"layer3.lantronix", "layer3.lenovo", "layer3.maipu", "layer3.meraki",
		"layer3.microsoft", "layer3.mikrotik", "layer3.n1600", "layer3.netonix",
		"layer3.netscreen", "layer3.netsnmp", "layer3.oneaccess", "layer3.onyx",
		"layer3.packetfront", "layer3.paloalto", "layer3.pf", "layer3.pica8",
		"layer3.redlion", "layer3.ruckuscontroller", "layer3.scalance", "layer3.siemens",
		"layer3.silverpeak", "layer3.sonic", "layer3.sonicwall", "layer3.sophos",
		"layer3.steelfusion", "layer3.steelhead", "layer3.steelheadex", "layer3.sun",
		"layer3.tachyon", "layer3.tasman", "layer3.teltonika", "layer3.teltonikarutos",
		"layer3.timetra", "layer3.vmware", "layer3.vyos", "layer3.whiterabbit",
	}, system, entities, pse, bridge)
	return dst
})

// Bump this revision whenever resolver semantics change. The automatic
// fingerprint also binds the exact permissions and built-in definitions.
var policyVersion = sync.OnceValue(func() string {
	data, err := json.Marshal(policies())
	if err != nil {
		panic(err)
	}
	return "4.0-" + hash(append(data, mib.Version()...))
})

// Endpoint is the non-secret execution scope for one reviewed driver.
type Endpoint struct {
	Target         string `json:"target"`
	Scope          string `json:"scope"`
	DeviceID       string `json:"device_id"`
	DriverID       string `json:"driver_id"`
	CatalogVersion string `json:"catalog_version"`
}

// An unconfigured device ID binds this endpoint, scope and model. It cannot
// distinguish two interchangeable units at the same management address.
func (e Endpoint) bound(oid string) Endpoint {
	if e.DeviceID == "" {
		e.DeviceID = "endpoint-" + hash([]byte(e.Target+"\x00"+e.Scope+"\x00"+oid))
	}
	return e
}

func (e Endpoint) valid() bool {
	_, known := policies()[e.DriverID]
	if !known || !validText(e.Scope, 512) {
		return false
	}
	for _, v := range []string{e.Target, e.CatalogVersion} {
		if !validText(v, 512) || strings.TrimSpace(v) == "" {
			return false
		}
	}
	return e.DeviceID == "" || (validText(e.DeviceID, 512) && strings.TrimSpace(e.DeviceID) != "")
}

// Matches checks the exact approved binding before and after authorization.
// The caller independently reads and verifies sysObjectID on the live reader.
func (d Document) Matches(e Endpoint) bool {
	return d.Version == version && d.PolicyVersion == policyVersion() && d.ObjectID != "" &&
		d.Endpoint == e.bound(string(d.ObjectID)) && d.valid()
}
