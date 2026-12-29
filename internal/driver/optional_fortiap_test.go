package driver

import (
	"fmt"
)

func fortiAPFixture(inputs map[string]any) map[string]sourceData {
	selected := make(map[string]sourceData)
	for leaf, raw := range inputs {
		result := sourceData{}
		switch x := raw.(type) {
		case map[string]any:
			result.Rows = make(componentFields)
			for suffix, v := range x {
				result.Rows[Index(suffix)] = sourceText(fmt.Sprint(v))
			}
		case string:
			result.Scalar = sourceText(x)
		default:
			result.Scalar.State = Absent
		}
		selected[leaf] = result
	}
	return selected
}
