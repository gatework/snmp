package inventory

import (
	"regexp"

	"github.com/gatework/snmp/internal/model"
)

var serialInDescription = regexp.MustCompile(`(?i)serial#?:\s*([a-z0-9]+)`)

// ChassisSerial prefers a reported serial over a description fallback.
// Ties resolve by numeric entPhysicalIndex without changing caller order.
func ChassisSerial(entities []Entity) model.Field[string] {
	var result model.Field[string]
	var bestID uint32
	explicit := false
	for i := range entities {
		e := &entities[i]
		if !(e.Parent.State == model.Present && e.Parent.Value == 0 || e.Class.State == model.Present && e.Class.Value == 3) {
			continue
		}
		direct := e.Serial.State == model.Present && e.Serial.Value != "" && e.Serial.Value != "0"
		if explicit && !direct || direct == explicit && result.State == model.Present && e.ID >= bestID {
			continue
		}
		if direct {
			result, bestID, explicit = e.Serial, e.ID, true
		} else if e.Description.State == model.Present {
			if m := serialInDescription.FindStringSubmatch(e.Description.Value); m != nil && m[1] != "0" {
				result, bestID = model.Field[string]{State: model.Present, Value: m[1]}, e.ID
			}
		}
	}
	if result.State != model.Present {
		result.State = model.Absent
	}
	return result
}
