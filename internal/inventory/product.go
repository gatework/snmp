package inventory

import (
	"regexp"
	"strings"
)

var (
	ciscoVersion  = regexp.MustCompile(`(?i)\bVersion\s+(\d+\.\d+(?:\([^)]+\)|\.\d+)[^,\s]*)`)
	ciscoReleases = map[string]*regexp.Regexp{
		"catalyst": regexp.MustCompile(`V(\d\.\d{2}\.\d{2})`),
		"css":      regexp.MustCompile(`Content Switch SW Version ([0-9.()]+) with SNMPv1/v2c Agent`),
		"css-sca":  regexp.MustCompile(`Cisco Systems Inc CSS-SCA-2FE-K9, ([0-9.()]+) Release `),
		"pix":      regexp.MustCompile(`Cisco PIX Security Appliance Version ([0-9.()]+)`),
		"asa":      regexp.MustCompile(`Cisco Adaptive Security Appliance Version ([0-9.()]+)`),
		"fwsm":     regexp.MustCompile(`Version (\d+\.\d+(?:\(\d+\))?)`),
		"ios-xr":   regexp.MustCompile(`Version (\d+[.\d]+)`),
	}
)

func ciscoRelease(os, desc string) string {
	if pattern := ciscoReleases[os]; pattern != nil {
		if s := capture(pattern, desc); s != "" {
			return s
		}
	}
	return capture(ciscoVersion, desc)
}

func stripPrefix(label, prefix string) string {
	if len(label) >= len(prefix) && strings.EqualFold(label[:len(prefix)], prefix) {
		return label[len(prefix):]
	}
	return label
}

func removePrefix(prefixes ...string) func(string) string {
	return func(label string) string {
		for _, name := range prefixes {
			label = stripPrefix(label, name)
		}
		return label
	}
}

func layer2Product(label string) string {
	label = stripPrefix(label, "hpSwitch")
	if strings.HasSuffix(strings.ToLower(label), "sysid") {
		label = label[:len(label)-5]
	}
	return layer3Product(label)
}

func layer3Product(label string) string {
	label = stripPrefix(label, "cisco")
	label = stripPrefix(label, "catalyst")
	return stripPrefix(label, "cat")
}

func hpProduct(label string) string {
	label = stripPrefix(label, "hpSwitch")
	label = stripPrefix(label, "arubaSwitch")
	if strings.HasPrefix(strings.ToUpper(label), "ARUBAJL") {
		return label[5:]
	}
	return label
}

func foundryProduct(label string) string {
	return strings.Replace(strings.TrimPrefix(label, "sn"), "Switch", "", 1)
}

func fortiProduct(label string) string {
	return fortiPrefix.ReplaceAllString(label, "")
}

func dellProduct(label string) string {
	return strings.TrimSuffix(strings.TrimPrefix(label, "dell"), "Switch")
}

func alteonProduct(label string) string {
	for _, part := range []string{"aceswitch", "aws", "ods"} {
		if after, ok := strings.CutPrefix(label, part); ok {
			label = after
			break
		}
	}
	if after, ok := strings.CutPrefix(label, "acedirector"); ok {
		return "AD" + after
	}
	for _, part := range []string{"copperModule", "fiberModule"} {
		if after, ok := strings.CutPrefix(label, part); ok {
			return "BladeCenter GbESM" + after
		}
	}

	return label
}

func ruckusProduct(label string) string {
	switch label {
	case "ruckusSCG200", "ruckusSZ100", "ruckusSZ50":
		return strings.TrimPrefix(label, "ruckus")
	case "ruckusWirelessSmartCellGatewayProducts":
		return "SCG"
	case "ruckusWirelessSmartZoneProducts":
		return "SmartZone"
	}
	return label
}
