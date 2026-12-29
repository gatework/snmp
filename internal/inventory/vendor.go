package inventory

import (
	"regexp"
	"strconv"
	"strings"

	"github.com/gatework/snmp/internal/catalog"
	"github.com/gatework/snmp/internal/model"
)

var (
	fortiSwitch    = regexp.MustCompile(`^FortiSwitch-(\S+)\s+v(\d+(?:\.\d+)+)`)
	fortiVersion   = regexp.MustCompile(`\d+(?:\.\d+)+`)
	fortiBanner    = regexp.MustCompile(`(?i)^Forti(Gate|Switch)\b`)
	huaweiVersion  = regexp.MustCompile(`V\d{3}[A-Za-z0-9]+`)
	h3cOS          = regexp.MustCompile(`(\S+)\s+Platform Software`)
	h3cVersion     = regexp.MustCompile(`(?i)Software Version ([^,]+),.*(Release\s\S+)`)
	h3cProduct     = regexp.MustCompile(`(?i)Product Version ([0-9.]+)`)
	aristaVersion  = regexp.MustCompile(`\bEOS\s+version\s+(\S+)`)
	nexusVersion   = regexp.MustCompile(`\),\s+Version\s+(.+?),`)
	junosVersion   = regexp.MustCompile(`(?:kernel JUNOS|version)\s+([^,\s]+)`)
	digits         = regexp.MustCompile(`[0-9]+`)
	arubaVersion   = regexp.MustCompile(`Version\s+(\d+\.\d+\.\d+\.\d+)`)
	extremeVersion = regexp.MustCompile(`(?i)Version\s+(\S+)`)
	f5osVersion    = regexp.MustCompile(`(?i)Appliance services version\s+(\S+)`)
	f5osRelease    = regexp.MustCompile(`^\d+\.\d+\.\d+`)
	huaweiLegacy   = regexp.MustCompile(`(?i)Version\s+([0-9.]+),?\s+(?:Release|Feature|\(\w+)\s+(\w+)`)
	huaweiVRP      = regexp.MustCompile(`\bVRP\b`)
	huaweiYS       = regexp.MustCompile(`(?i)\bYunShan OS\b`)
)

func parseHuawei(p Provider, out *model.Inventory) {
	assign(&out.Version, huaweiDescription(p.Description, out))
}

func parseH3C(p Provider, out *model.Inventory) {
	assign(&out.Version, h3cDescription(p.Description, out))
}

func parseCisco(p Provider, out *model.Inventory) {
	out.OS = ciscoOS(p.Description)
	assign(&out.Version, ciscoRelease(out.OS, p.Description))
}

func parseArista(p Provider, out *model.Inventory) {
	assign(&out.Version, capture(aristaVersion, p.Description))
}

func parseNexus(p Provider, out *model.Inventory) {
	assign(&out.Version, capture(nexusVersion, p.Description))
}

func parseJuniper(p Provider, out *model.Inventory) {
	assign(&out.Version, capture(junosVersion, p.Description))
}

func parseAruba(p Provider, out *model.Inventory) {
	if p.enterprise() == "6486" {
		out.Vendor, out.OS = "alcatel-lucent", "aos-w"
	}
	assign(&out.Version, capture(arubaVersion, p.Description))
}

func parseExtreme(p Provider, out *model.Inventory) {
	if strings.Contains(strings.ToLower(p.Description), "xos") {
		out.OS = "xos"
	}
	assign(&out.Version, capture(extremeVersion, p.Description))
}

func parseF5OS(p Provider, out *model.Inventory) {
	assign(&out.Version, f5osDescription(p.Description))
}

func parseDell(p Provider, out *model.Inventory) {
	out.Vendor = p.dellVendor()
	out.OS = out.Vendor
}

func dellName(b catalog.Binding, v model.Value) (string, error) {
	name, err := decodeText(b, v)
	return digits.FindString(name), err
}

func dellEnum(b catalog.Binding, v model.Value) (string, error) {
	if v.Kind != model.Integer {
		return "", model.ErrMalformed
	}
	for name, id := range b.Enums {
		if id == v.Int {
			return name, nil
		}
	}
	return strconv.FormatInt(v.Int, 10), nil
}

func capture(re *regexp.Regexp, text string) string {
	if m := re.FindStringSubmatch(text); m != nil {
		return m[1]
	}
	return ""
}

func normalizePAN(out *model.Inventory) {
	out.Model.Value = strings.TrimPrefix(out.Model.Value, "pan")
}

func normalizeJuniper(out *model.Inventory) {
	out.Model.Value = strings.ToUpper(out.Model.Value)
}

// FORTINET-CORE-MIB assigns separate product families below PEN 12356.
// FortiAnalyzer and FortiManager deliberately share the same version object.
// Do not query another family's version when an agent omits its own.
var fortinetVersions = map[string][]scalar{
	"101": text("fgSysVersion"),
	"102": text("fmSysVersion"),
	"103": text("fmSysVersion"),
	"106": text("fs_version"),
	"113": text("facSysVersion"),
}

func selectFortinet(p Provider, s *strategy) {
	suffix, ok := strings.CutPrefix(string(p.ObjectID), "1.3.6.1.4.1.12356.")
	if ok {
		family, _, _ := strings.Cut(suffix, ".")
		s.version = fortinetVersions[family]
		return
	}
	// sysObjectID may be omitted. Use a clearly named series when present.
	switch strings.ToLower(capture(fortiBanner, strings.TrimSpace(p.Description))) {
	case "switch":
		s.version = fortinetVersions["106"]
	case "gate":
		s.version = fortinetVersions["101"]
	}
}

func normalizeFortinet(out *model.Inventory) {
	if m := fortiSwitch.FindStringSubmatch(out.Version.Value); m != nil {
		out.Model = present("FS-" + m[1])
		out.Version = present(m[2])
	} else if version := fortiVersion.FindString(out.Version.Value); version != "" {
		out.Version = present(version)
	}
}

var (
	ciscoXE     = regexp.MustCompile(`Denali|Fuji|Everest|Gibraltar|Amsterdam|Bengaluru|Cupertino|Dublin|IOS[ -]?XE`)
	fortiPrefix = regexp.MustCompile(`(?i)^f[grsw][tfw]?`)
)

func ciscoOS(description string) string {
	if ciscoXE.MatchString(description) {
		return "ios-xe"
	}
	for _, entry := range [][2]string{
		{"IOS XR", "ios-xr"}, {"IOS", "ios"}, {"catalyst", "catalyst"}, {"Content Switch SW", "css"},
		{"Cisco Systems Inc CSS-SCA-", "css-sca"}, {"Cisco PIX Security Appliance", "pix"},
		{"Cisco Adaptive Security Appliance", "asa"}, {"Cisco SAN-OS", "san-os"},
		{"Cisco Secure FWSM Firewall", "fwsm"}, {"Firewall Services Module", "fwsm"},
	} {
		if strings.Contains(description, entry[0]) || (entry[1] == "catalyst" && strings.Contains(strings.ToLower(description), "catalyst")) {
			return entry[1]
		}
	}
	return ""
}

func (p Provider) enterprise() string {
	id := strings.TrimPrefix(string(p.ObjectID), ".")
	rest, ok := strings.CutPrefix(id, "1.3.6.1.4.1.")
	if !ok {
		return ""
	}
	number, _, _ := strings.Cut(rest, ".")
	return number
}

func h3cDescription(desc string, result *model.Inventory) string {
	var version string
	if _, tail, ok := strings.Cut(desc, "\n"); ok {
		if line, _, ok := strings.Cut(tail, "\n"); ok && strings.TrimSpace(line) != "" {
			result.Model = present(strings.TrimSpace(line))
		}
	}
	if m := h3cOS.FindStringSubmatch(desc); m != nil {
		result.OS = m[1]
	}
	if m := h3cVersion.FindStringSubmatch(desc); m != nil {
		version = m[1] + " " + m[2]
	}
	if m := h3cProduct.FindStringSubmatch(desc); m != nil {
		version = m[1]
	}

	return version
}

func huaweiDescription(desc string, result *model.Inventory) string {
	var version string
	result.OS = "huawei"
	if huaweiVRP.MatchString(desc) {
		result.OS = "VRP"
	} else if huaweiYS.MatchString(desc) {
		result.OS = "YunShan OS"
	}
	version = huaweiVersion.FindString(desc)
	if version == "" {
		if m := huaweiLegacy.FindStringSubmatch(desc); m != nil {
			version = m[1] + " " + m[2]
		}
	}

	return version
}

func f5osDescription(desc string) string {
	version := capture(f5osVersion, desc)
	if release := f5osRelease.FindString(version); release != "" {
		return release
	}
	return version
}

func (p Provider) dellVendor() string {
	switch p.enterprise() {
	case "2":
		return "ibm"
	case "3955":
		return "linksys"
	default:
		return "dell"
	}
}
