package driver

import (
	"strconv"
)

// enumLabels builds the reverse display map once per column. In case of
// aliases choose deterministically, independent of Go map iteration.
func (t *projection) enumLabels(sym Symbol) map[uint32]string {
	b, _ := t.directory().Lookup(sym)
	out := make(map[uint32]string, len(b.Enums))
	for label, id := range b.Enums {
		key := uint32(id)
		if out[key] == "" || label < out[key] {
			out[key] = label
		}
	}
	return out
}

func (t *projection) enumLabel(sym Symbol, key Index, names map[uint32]string) Field[string] {
	id := t.number(sym, key)
	if id.State != Present {
		return Field[string]{State: id.State}
	}
	label := names[id.Value]
	if label == "" {
		label = strconv.FormatUint(uint64(id.Value), 10)
	}
	return Field[string]{State: Present, Value: label}
}
