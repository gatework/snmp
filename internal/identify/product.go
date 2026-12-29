package identify

import (
	"regexp"
	"strings"

	"github.com/gatework/snmp/internal/model"
)

// MatchProduct refines MatchRead using the unambiguous registration for the
// supplied sysObjectID. The caller must resolve the label from the pinned MIB
// directory. Never use a free-form model name as a registration.
func MatchProduct(in Identity, evidence Evidence, label string) (Profile, error) {
	p, err := MatchRead(in, evidence)
	if err != nil || in.ObjectID == "" || label == "" || p.Rule == "conflict" {
		return p, err
	}
	oid, err := model.ParseOID(string(in.ObjectID))
	if err != nil {
		return Profile{}, err
	}
	product, ok := strings.CutPrefix(string(oid), "1.3.6.1.4.1.9.1.")
	if !ok || strings.Contains(product, ".") {
		return p, nil
	}
	for _, series := range ciscoProducts {
		if !series.label.MatchString(label) {
			continue
		}
		if p.Driver == series.driver {
			return p, nil
		}
		if p.Rule == "enterprise" || p.Driver == "layer2.catalyst" &&
			strings.HasPrefix(label, "catalyst3560") && strings.Contains(in.Description, "WS-C3560") {
			return Profile{series.driver, "product"}, nil
		}
		return Profile{"standard", "conflict"}, nil
	}
	return p, nil
}

// Complete CISCO-PRODUCTS-MIB labels select a strategy shared across SKUs.
// The 1200 and 1300 series share an implementation, as do 3550 and 3560.
var ciscoProducts = []struct {
	driver string
	label  *regexp.Regexp
}{
	{"layer3.c1300", pattern(`^ciscoC(1200|1300X?)(8|10|12|16|24|48)[A-Z][A-Z0-9]*$`)},
	{"layer3.c3550", pattern(`^catalyst35(50|60(v2|G|E)?)(8|12|24|48)[A-Za-z]*$`)},
	{"layer3.c9800", pattern(`^ciscoC9800(CL|40|80|LC|LF)K9$`)},
}
