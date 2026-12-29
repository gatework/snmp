// Package accessline interprets DOCSIS modem identity records.
package accessline

import (
	"strings"

	"github.com/gatework/snmp/internal/model"
)

// Describe implements DocsisCM's case-sensitive vendor, model, OS and
// software-revision methods. Empty delimited fields remain present.
func Describe(description string) model.Inventory {
	return model.Inventory{
		Vendor:  part(description, "VENDOR: ", ";").Value,
		Model:   part(description, "MODEL: ", ">>"),
		OS:      "CM",
		Version: part(description, "SW_REV: ", ";"),
	}
}

func part(description, start, end string) model.Field[string] {
	for line := range strings.SplitSeq(description, "\n") {
		_, rest, ok := strings.Cut(line, start)
		if !ok {
			continue
		}
		if text, _, ok := strings.Cut(rest, end); ok {
			return model.Field[string]{Value: text, State: model.Present}
		}
	}
	return model.Field[string]{State: model.Absent}
}
