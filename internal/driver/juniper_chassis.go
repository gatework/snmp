package driver

import (
	"context"
	"errors"
	"fmt"
)

const (
	juniperClass = "layer3.juniper"
	jnxRoles     = "jnxVirtualChassisMemberRole"
	jnxModels    = "jnxVirtualChassisMemberModel"
	jnxSerials   = "jnxVirtualChassisMemberSerialnumber"
)

type juniperView struct {
	client *Client
	issue  error
	master Index
}

func (j *juniperView) fail(key string, err error) {
	if j.issue == nil {
		j.issue = fmt.Errorf("%s: %w", key, err)
	}
}

// Resolve exactly one master. Interrupted membership cannot establish uniqueness.
func (j *juniperView) roles(ctx context.Context) {
	col, err := j.client.strategyColumn(ctx, "JUNIPER-VIRTUALCHASSIS-MIB::jnxVirtualChassisMemberRole")
	if col.Completion == Unsupported {
		return
	}
	if err != nil || col.Completion != Complete {
		j.fail(jnxRoles, errors.Join(ErrIncomplete, err))
		return
	}
	for idx, f := range col.Data {
		role, e := unsigned32(f.Value)
		if e != nil || f.State != Present || role < 1 || role > 3 {
			j.fail(jnxRoles, ErrMalformed)
			return
		}
		if role != 1 {
			continue
		}
		if j.master != "" {
			j.fail(jnxRoles, ErrMalformed)
			return
		}
		j.master = idx
	}
}
