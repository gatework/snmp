package inventory

import (
	"strings"

	"github.com/gatework/snmp/internal/model"
)

var instantOnVersion = patterns("", `\bInstantOn_\w+?_(\d+(?:\.\d+)+)`)

// These are exact sysObjectID registrations from SNMP::Info 3.986002.
// A vEdge Cloud identifier alone cannot prove the vBond service is running.
var viptelaProducts = map[string]string{
	"1": "vsmart", "2": "vmanage", "3": "vbond", "12": "vedgeCloud",
	"101": "nfvis-ENCS5100", "102": "nfvis-ENCS5400", "103": "nfvis-UCSC-M5", "104": "nfvis-UCSC-E",
	"105": "nfvis-CSP2100", "106": "nfvis-CSP2100-X1", "107": "nfvis-CSP2100-X2",
	"108": "nfvis-CSP-5444", "109": "nfvis-CSP-5456", "110": "nfvis-C8200-UCPE",
	"111": "nfvis-C8200-UCPEVM", "112": "nfvis-CSP-5400", "113": "nfvis-CSP-5216",
	"114": "nfvis-CSP-5228", "115": "nfvis-CSP-5436", "116": "nfvis-UCSC-C240-M6SN",
	"117": "nfvis-UCSC-C240-M6N", "118": "nfvis-UCSC-C240-M6SX", "119": "nfvis-UCSC-C240-M6S",
	"120": "nfvis-UCSC-C220-M6S", "121": "nfvis-UCSC-C220-M6N", "122": "nfvis-C8300-UCPE-1N20",
}

func parseViptela(p Provider, out *model.Inventory) {
	if product, ok := strings.CutPrefix(string(p.ObjectID), "1.3.6.1.4.1.41916.3.2."); ok {
		assign(&out.Model, viptelaProducts[product])
	}
}
