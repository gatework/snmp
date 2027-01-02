package identify

import (
	"maps"
	"slices"
)

// Drivers lists the read implementations referenced by the identity rules.
func Drivers() []string {
	names := map[string]struct{}{"standard": {}, "layer1": {}, "layer2": {}, "layer3": {}, "layer7": {}}
	for _, list := range enterprises {
		for _, name := range list {
			names[name] = struct{}{}
		}
	}
	for _, rule := range readProducts {
		names[rule.driver] = struct{}{}
	}
	for _, group := range identityRules {
		for _, rule := range group {
			names[rule.driver] = struct{}{}
		}
	}
	return slices.Sorted(maps.Keys(names))
}
