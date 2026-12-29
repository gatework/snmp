package driver

import (
	"context"
	"errors"
	"strconv"
	"strings"

	"github.com/gatework/snmp/internal/query"
)

// ContextSpec contains only the logical identifier and public context naming
// rules. The v2c naming template is never expanded into a community by this library.
type ContextSpec struct {
	Kind, ID, V3 string
	V2Template   string
}

// ContextKinds determines the active protocol selection without opening another context.
func (c *Client) ContextKinds(ctx context.Context, feature string) ([]string, error) {
	if err := c.CheckOpen(ctx); err != nil {
		return nil, err
	}
	ctx = c.operation(ctx)
	switch feature {
	case "vrf":
		v := c.vrfRead(ctx)
		v.mode(ctx)
		if !v.whole() {
			return nil, v.contextError()
		}
		if v.contextual {
			return []string{"vrf"}, nil
		}
	case "stp":
		switch id := c.Provider(ctx, "switching"); id {
		case "layer3.nexus":
			return []string{"vlan", "mst"}, nil
		case "layer3.juniper":
			if c.scope != "" {
				return nil, nil
			}
			return c.juniperTreeContexts(ctx)
		default:
			if ciscoVLANContexts(id) {
				return []string{"vlan"}, nil
			}
		}
	case "fdb":
		indexed, err := c.vlanIndexing(ctx, c.Provider(ctx, "switching"))
		if err != nil {
			return nil, err
		}
		if indexed {
			return []string{"vlan"}, nil
		}
	}
	return nil, nil
}

func ciscoVLANContexts(id string) bool {
	switch id {
	case "ciscostpextensions", "layer2.c1900", "layer2.c2900", "layer2.catalyst", "layer2.cisco", "layer3.c3550", "layer3.c4000", "layer3.c6500", "layer3.cisco", "layer3.ciscoswitch", "layer3.nexus":
		return true
	}
	return false
}

func (c *Client) vlanIndexing(ctx context.Context, id string) (bool, error) {
	switch id {
	case "layer3.cisco":
		version, err := query.Get(ctx, c.reader, c.Directory, query.Scalar[uint32]{Symbol: "CISCO-VTP-MIB::vtpVersion", Decode: unsigned32})
		return version.State == Present && version.Value != 0, err
	case "layer2.c1900", "layer2.c2900", "layer2.catalyst", "layer3.c3550", "layer3.c4000", "layer3.c6500", "layer3.ciscoswitch", "layer3.nexus":
		return true, nil
	}
	return false, nil
}

func (v *vrfRead) contextError() error {
	return errors.Join(ErrIncomplete, v.rowIssue, errors.Join(v.issues...))
}

// ContextSpec describes the protocol naming rule for a logical scope.
func (c *Client) ContextSpec(ctx context.Context, kind, id string) (Field[ContextSpec], error) {
	if e := c.CheckOpen(ctx); e != nil {
		return Field[ContextSpec]{}, e
	}
	ctx = c.operation(ctx)
	absent := Field[ContextSpec]{State: Absent}
	spec := ContextSpec{Kind: kind, ID: id}
	switch kind {
	case "vlan", "mst":
		provider := c.Provider(ctx, "switching")
		n, e := strconv.ParseUint(id, 10, 12)
		if e != nil || strconv.FormatUint(n, 10) != id || n == 4095 || kind == "vlan" && n == 0 {
			return Field[ContextSpec]{}, ErrMalformed
		}
		if kind == "mst" {
			if provider != "layer3.nexus" {
				return absent, nil
			}
			spec.V3 = "mst-" + id
			v := c.vrfRead(ctx)
			v.loadVRF(ctx, cContextMappingVRFName)
			if !v.whole() {
				return Field[ContextSpec]{}, v.contextError()
			}
			if !v.mappedContext(spec.V3) {
				return absent, nil
			}
			spec.V2Template = "%s@" + spec.V3
		} else if provider == "layer3.juniper" {
			spec.V3 = "default::" + id
			spec.V2Template = spec.V3 + "@%s"
		} else if ciscoVLANContexts(provider) {
			spec.V3 = "vlan-" + id
			spec.V2Template = "%s@" + id
		} else {
			return absent, nil
		}
	case "vrf":
		if !vrfNameOK(id) || id == "default" {
			return absent, nil
		}
		return c.vrfRead(ctx).contextSpec(ctx, spec)
	default:
		return absent, nil
	}
	return Field[ContextSpec]{State: Present, Value: spec}, nil
}

func (v *vrfRead) mappedContext(name string) bool {
	for k := range v.columns[cContextMappingVRFName].Data {
		if ctx, ok := vrfOctetKey(k); ok && ctx == name {
			return true
		}
	}
	return false
}

func (v *vrfRead) contextSpec(ctx context.Context, spec ContextSpec) (Field[ContextSpec], error) {
	v.mode(ctx)
	scope, found := v.scopeOf(ctx, spec.ID)
	if !v.whole() {
		return Field[ContextSpec]{}, v.contextError()
	}
	if !found {
		return Field[ContextSpec]{State: Absent}, nil
	}
	spec.V3 = scope
	escaped := strings.ReplaceAll(scope, "%", "%%")
	switch v.id {
	case "layer3.extreme":
	case "layer3.juniper":
		spec.V2Template = escaped + "@%s"
	case "layer3.voss", "rapidcityvrf":
		for _, k := range SortedIndices(v.columns[vrfRCName].Data) {
			if k != "0" && v.text(vrfRCName, k).Value == spec.ID {
				spec.V2Template = "%s::" + string(k)
				break
			}
		}
	default:
		spec.V2Template = "%s@" + escaped
	}
	return Field[ContextSpec]{State: Present, Value: spec}, nil
}

// VSTP requires complete control and instance tables. A failed walk cannot
// prove the absence of MST instances.
func (c *Client) juniperTreeContexts(ctx context.Context) ([]string, error) {
	control, err := c.strategyColumn(ctx, "JUNIPER-MIMSTP-MIB::jnxMIMstSystemControl")
	if err != nil {
		return nil, err
	}
	if control.Completion != Complete {
		return nil, ErrIncomplete
	}
	extra := false
	for k, cell := range control.Data {
		n, e := unsigned32(cell.Value)
		if cell.State != Present || e != nil {
			return nil, ErrMalformed
		}
		if k == "0" {
			if n == 1 {
				return nil, nil
			}
			continue
		}
		if n != 2 {
			return nil, nil
		}
		extra = true
	}
	if !extra {
		return nil, nil
	}
	instances, err := c.strategyColumn(ctx, "JUNIPER-MIMSTP-MIB::jnxMIMstMstiBridgePriority")
	if err != nil {
		return nil, err
	}
	if instances.Completion != Complete {
		return nil, ErrIncomplete
	}
	if len(instances.Data) == 0 {
		return []string{"vlan"}, nil
	}
	return nil, nil
}
