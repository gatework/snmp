package routing

import (
	"errors"
	"math"

	"github.com/gatework/snmp/internal/model"
)

// Owners associates an interface with its explicitly observed instance.
type Owners map[model.IfIndex]string

// Owns treats unassigned ports as default only after the ownership walk completed.
func (m Owners) Owns(port model.IfIndex, name string) bool {
	if owner, ok := m[port]; ok {
		return owner == name
	}
	return name == "default"
}

func (m Owners) assign(id model.IfIndex, name string) error {
	if id == 0 || id > math.MaxInt32 {
		return model.ErrMalformed
	}
	if previous, found := m[id]; found && previous != name {
		return errors.Join(model.ErrIncomplete, model.ErrMalformed)
	}
	m[id] = name
	return nil
}

// Membership resolves device and caller observations without choosing between
// conflicting owners. A named exclusion with an empty slice declares that the
// corresponding context has been checked and contains no interfaces.
func Membership(rows []Instance, excluded map[string][]model.IfIndex) (Owners, error) {
	owners := make(Owners)
	known := make(map[string]bool, len(rows))
	for _, row := range rows {
		known[row.Name] = !row.Default
		for _, id := range row.Interfaces {
			if err := owners.assign(id, row.Name); err != nil {
				return nil, err
			}
		}
	}
	for name, ids := range excluded {
		if !known[name] || name == "default" || name == "" {
			return nil, model.ErrMalformed
		}
		for _, id := range ids {
			if err := owners.assign(id, name); err != nil {
				return nil, err
			}
		}
	}
	return owners, nil
}
