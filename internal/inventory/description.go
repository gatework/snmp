package inventory

import (
	"regexp"
	"strings"

	"github.com/gatework/snmp/internal/accessline"
	"github.com/gatework/snmp/internal/model"
)

// patterns builds a description parser once for the associated driver. No
// expression can match a device unless discovery selected this strategy.
func patterns(product, version string, more ...func(Provider, *model.Inventory)) func(Provider, *model.Inventory) {
	compile := func(pattern string) *regexp.Regexp {
		if pattern == "" {
			return nil
		}
		return regexp.MustCompile(pattern)
	}
	name, release := compile(product), compile(version)
	return func(p Provider, out *model.Inventory) {
		if name != nil {
			assign(&out.Model, capture(name, p.Description))
		}
		if release != nil {
			assign(&out.Version, capture(release, p.Description))
		}
		for _, parse := range more {
			parse(p, out)
		}
	}
}

func assign(field *model.Field[string], text string) {
	if text != "" {
		*field = present(text)
	}
}

var (
	dlink          = regexp.MustCompile(`(?i)^D-Link\s+(\S+)\s+HW\s+\S+\s+Firmware\s+V?(\S+)\s+SerialNo\s+([^\s,]+)`)
	merakiProduct  = regexp.MustCompile(`(?i)^=?Meraki\s+(\S+)`)
	merakiGeneric  = regexp.MustCompile(`(?i)^(?:cloud|managed|networks?|security|wireless|access|switch|router)\b`)
	picaOS         = regexp.MustCompile(`(?i)(\S+)\s+Platform Software`)
	siemensVersion = regexp.MustCompile(`(?i)\b(?:FW|SW):\s*(?:Version\s*)?V?\.?\s*(\d+(?:[.\s]\d+)*)`)
	siemensModels  = []*regexp.Regexp{
		regexp.MustCompile(`(?i)^Siemens,?\s*SIMATIC\s+(?:S7|HMI),\s*([^,]+)`),
		regexp.MustCompile(`(?i)^Siemens,?\s*(SIMOCODE\s+[^,]+)`),
		regexp.MustCompile(`(?i)^Siemens,?\s*SINAMICS,\s*([^,]+)`),
		regexp.MustCompile(`(?i)^Siemens\s+Soft\s+starter\s+([^,]+)`),
		regexp.MustCompile(`(?i)\b(6[A-Z0-9]{3}\s+\d{3}-[A-Z0-9]+-[A-Z0-9]+)\b`),
	}
)

func parseModem(p Provider, out *model.Inventory) {
	*out = accessline.Describe(p.Description)
}

func parseSONiC(_ Provider, out *model.Inventory) {
	out.Vendor = sonicVendor(out.Model.Value)
}

func parsePica(p Provider, out *model.Inventory) {
	out.OS = capture(picaOS, p.Description)
}

func parsePacketfront(p Provider, out *model.Inventory) {
	if strings.Contains(strings.ToLower(p.Description), "drgos") {
		out.OS = "drgos"
	}
}

func parseDLink(p Provider, out *model.Inventory) {
	if m := dlink.FindStringSubmatch(p.Description); m != nil {
		out.Model, out.Version, out.SerialCandidate = present(m[1]), present(m[2]), present(m[3])
	}
}

func parseMeraki(p Provider, out *model.Inventory) {
	if name := capture(merakiProduct, p.Description); name != "" && !merakiGeneric.MatchString(name) {
		out.Model = present(name)
	}
}

func parseNetSNMP(p Provider, out *model.Inventory) {
	fields := strings.Fields(p.Description)
	if len(fields) >= 2 {
		out.OS = fields[0]
	}
	if len(fields) >= 4 {
		out.Version = present(fields[2])
	}
}

func parseVyOS(p Provider, out *model.Inventory) {
	out.OS = "Vyatta"
	if strings.Contains(strings.ToLower(p.Description), "vyos") {
		out.OS = "VyOS"
	}
	out.Vendor, out.Model = out.OS, present(out.OS)
	if words := strings.Fields(p.Description); len(words) > 1 {
		out.Version = present(words[len(words)-1])
	}
}

func parseTPLink(p Provider, out *model.Inventory) {
	assign(&out.Model, strings.TrimSpace(p.Description))
}

func parseSiemens(p Provider, out *model.Inventory) {
	for _, pattern := range siemensModels {
		if name := capture(pattern, p.Description); name != "" && !strings.EqualFold(name, "unknown") {
			out.Model = present(name)
			break
		}
	}
	assign(&out.Version, strings.Join(strings.Fields(capture(siemensVersion, p.Description)), "."))
}

func sonicVendor(product string) string {
	result := "sonic"
	if vendor, _, ok := strings.Cut(product, "-"); ok {
		switch strings.ToLower(vendor) {
		case "accton":
			result = "accton"
		case "dell", "dellemc", "force10":
			result = "dell"
		}
	}

	return result
}
