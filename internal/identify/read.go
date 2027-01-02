package identify

import (
	"regexp"
	"strings"

	"github.com/gatework/snmp/internal/model"
)

// MatchRead selects a read strategy from the standard identity fields available
// to this session. OID-only and cross-layer matches must never authorize SET.
// A conflict leaves the caller with standard queries and the original facts.
func MatchRead(in Identity, evidence Evidence) (Profile, error) {
	in.Description = strings.TrimSpace(in.Description)
	if in.Description == "undef" {
		in.Description = ""
	}
	if in.ObjectID == "" && in.Services == 0 && in.Description == "" {
		return Profile{}, model.ErrMissing
	}
	f, err := in.facts(evidence)
	if err != nil {
		return Profile{}, err
	}
	p := f.classify(in.Services)
	owner, banner := f.enterpriseDriver(), f.bannerDriver()
	if p.Rule == "generic" && owner != "" {
		p = Profile{owner, "enterprise"}
	}
	if p.Rule == "generic" || p.Rule == "enterprise" {
		p = f.refine(p, banner)
	}
	// Alcatel-Lucent's AOS-W controllers use Aruba tables. Require both
	// the enterprise and the controller banner to select this OEM profile.
	if f.enterprise == "6486" && aosW.MatchString(f.description) && (p.Driver == owner || p.Driver == "layer3.aruba") {
		return Profile{"layer3.aruba", "oem"}, nil
	}
	p = f.readProduct(p, banner)
	if p.Rule == "conflict" || conflict(owner, banner) || conflict(owner, p.Driver) || conflict(banner, p.Driver) {
		return Profile{"standard", "conflict"}, nil
	}
	// The controller's unqualified "ArubaOS" pattern also matches wired
	// ArubaOS-CX switches. Preserve their distinct switch implementation.
	if p.Driver == "layer3.aruba" {
		if owner == "layer3.arubacx" {
			return Profile{owner, "enterprise"}, nil
		}
		if banner == "layer3.arubacx" {
			return Profile{banner, "description"}, nil
		}
	}
	return p, nil
}

// sysServices describes enabled services, so a layer-2 service mask alone
// cannot exclude a vendor with only a layer-3 implementation.
func (f facts) enterpriseDriver() string {
	for _, layer := range [...]int{3, 2, 7, 1} {
		if d := enterprises[layer][f.enterprise]; d != "" {
			return d
		}
	}
	return ""
}

// Across layer boundaries permit an exact product rule or a model supported
// by the enterprise or an explicit vendor banner. Never select a model from
// an incidental substring in an otherwise unrelated description.
func (f facts) refine(base Profile, banner string) Profile {
	anchor := family(banner)
	if anchor == "" && base.Rule == "enterprise" {
		anchor = family(base.Driver)
	}
	var selected Profile
	for _, stage := range [...]string{"layer3", "layer2", "layer1", "other"} {
		var candidate Profile
		for _, r := range identityRules[stage] {
			if r.product == nil && (anchor == "" || family(r.driver) != anchor) {
				continue
			}
			if r.matches(f) {
				candidate = Profile{r.driver, r.id}
			}
		}
		if candidate.Driver != "" {
			if selected.Driver != "" && selected.Driver != candidate.Driver {
				return base
			}
			selected = candidate
		}
	}
	if selected.Driver != "" {
		return selected
	}
	// An unknown enterprise with a generic brand mention is weaker than
	// a rebranded model matched by one of the explicit rules above.
	if base.Rule == "generic" && f.enterprise != "" {
		return base
	}
	if banner != "" && (base.Rule == "generic" || base.Driver == "layer3.netsnmp" || banner == "layer3.nexus") {
		return Profile{banner, "description"}
	}
	return base
}

var aosW = pattern(`^AOS-W([[:space:],:]|$)`)

// Anchor the fallback at the start of sysDescr. Free-form mentions of other
// vendors later in a banner are common on OEM and modular devices.
var banners = []struct {
	driver string
	descr  *regexp.Regexp
}{
	{"layer3.nexus", pattern(`(?i)^Cisco\s+(NX-OS|Nexus)\b`)},
	{"layer3.cisco", pattern(`(?i)^(Cisco|Catalyst)\b`)},
	{"layer3.huawei", pattern(`(?i)^(Huawei|VRP Version|YunShan OS)\b`)},
	{"layer3.h3c", pattern(`(?i)^H3C\b`)},
	{"layer3.arista", pattern(`(?i)^Arista\b`)},
	{"layer3.juniper", pattern(`(?i)^(Juniper|JUNOS)\b`)},
	{"layer3.paloalto", pattern(`(?i)^Palo Alto Networks\b`)},
	{"layer3.fortinet", pattern(`(?i)^(Fortinet|FortiGate|FortiSwitch)\b`)},
	{"layer3.arubacx", pattern(`(?i)^(ArubaOS-CX|AOS-CX)\b`)},
}

func (f facts) bannerDriver() string {
	for _, b := range banners {
		if b.descr.MatchString(f.description) {
			return b.driver
		}
	}
	return ""
}

func conflict(a, b string) bool {
	x, y := family(a), family(b)
	return x != "" && y != "" && x != y
}

// A family is a compatibility key, not a manufacturer label. Multiple
// platforms can share one enterprise. Agent software gives no hardware hint.
func family(driver string) string {
	switch driver {
	case "standard", "layer1", "layer2", "layer3", "layer7", "layer3.netsnmp", "layer3.sonic", "docsiscm":
		return ""
	case "layer2.cisco", "layer2.ciscosb", "layer2.c1900", "layer2.c2900", "layer2.catalyst",
		"layer2.aironet", "layer2.airespace", "layer3.aironet", "layer3.cisco", "layer3.ciscoswitch",
		"layer3.c1300", "layer3.c3550", "layer3.c4000", "layer3.c6500", "layer3.c9800",
		"layer3.ciscoasa", "layer3.ciscofwsm", "layer3.nexus", "layer7.ciscoips", "layer3.meraki", "layer7.viptela":
		return "cisco"
	case "layer3.lancom", "layer3.lancomsx":
		return "lancom"
	case "layer3.mikrotik", "layer2.mikrotikswos":
		return "mikrotik"
	case "layer2.hp", "layer2.hp4000", "layer2.hpvc", "layer3.hp9300":
		return "hp"
	case "layer3.aruba", "layer3.arubainstant", "layer3.arubacx":
		return "aruba"
	case "layer2.fortiap", "layer3.fortinet":
		return "fortinet"
	case "layer3.juniper", "layer3.erx", "layer3.netscreen":
		return "juniper"
	case "layer3.extreme", "layer3.extremewing", "layer3.voss":
		return "extreme"
	case "layer3.teltonika", "layer3.teltonikarutos":
		return "teltonika"
	case "layer1.allied", "layer2.allied":
		return "allied"
	case "layer3.steelhead", "layer3.steelheadex", "layer3.steelfusion":
		return "steelhead"
	case "layer3.edgeswitch", "layer2.ubiquiti":
		return "edgeswitch"
	case "layer3.passport", "layer3.n1600", "layer2.baystack", "layer1.bayhub", "layer3.bayrs":
		return "bay"
	default:
		return driver
	}
}
