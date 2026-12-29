package driver

import (
	"fmt"
	"strings"
)

// Evaluate status codes before considering any MIB enum label.
func maipuCode(f Field[sourceValue]) string {
	if f.State != Present {
		return ""
	}
	if n, err := unsigned32(f.Value.Raw); err == nil {
		return string(numberKey(n))
	}
	return f.Value.Text
}

func maipuStatus(inputs map[string]sourceData, kind string, id Index) string {
	if maipuCode(inputs["mp_"+kind+"_online"].Rows[id]) == "2" {
		return "offline"
	}
	switch maipuCode(inputs["mp_"+kind+"_alarm"].Rows[id]) {
	case "1":
		return "normal"
	case "2":
		return "alarm"
	}
	return ""
}

// Position is the one-based rank of the hardware index in the union of
// columns, even if a particular supply has no type or alarm value.
func maipuValue(key string, inputs map[string]sourceData) Field[sourceValue] {
	absent := Field[sourceValue]{State: Absent}
	columns := []string{"mp_power_type", "mp_power_online", "mp_power_alarm"}
	if key == "fan" {
		columns = []string{"mp_fan_online", "mp_fan_alarm"}
	}
	indexes := map[Index]bool{}
	for _, column := range columns {
		for id := range inputs[column].Rows {
			indexes[id] = true
		}
	}
	ordered := SortedIndices(indexes)
	if len(ordered) == 0 {
		return absent
	}
	if key == "fan" {
		return maipuFans(inputs, ordered)
	}
	pos := 0
	switch key {
	case "ps1_type", "ps1_status":
	case "ps2_type", "ps2_status":
		pos = 1
	default:
		return absent
	}
	if pos >= len(ordered) {
		return absent
	}
	id := ordered[pos]
	if strings.HasSuffix(key, "_status") {
		if state := maipuStatus(inputs, "power", id); state != "" {
			return sourceText(state)
		}
		return absent
	}
	switch maipuCode(inputs["mp_power_type"].Rows[id]) {
	case "1", "3":
		return sourceText("AC")
	case "2", "4":
		return sourceText("DC")
	}
	return absent
}

func maipuFans(inputs map[string]sourceData, ordered []Index) Field[sourceValue] {
	var faults []string
	for i, id := range ordered {
		state := maipuStatus(inputs, "fan", id)
		switch state {
		case "normal":
			continue
		case "":
			state = "unknown"
		}
		faults = append(faults, fmt.Sprintf("Fan %d: %s", i+1, state))
	}
	if len(faults) == 0 {
		return sourceText("normal")
	}
	return sourceText(strings.Join(faults, ", "))
}
