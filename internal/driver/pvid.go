package driver

import (
	"context"
	"errors"

	"github.com/gatework/snmp/internal/model"
	"github.com/gatework/snmp/internal/switching"
)

// PortPVID retains the original ingress evidence. Inferred marks a unique
// untagged EXOS VLAN when the agent has no ingress table.
type PortPVID struct {
	Source    Symbol
	Index     Index
	Interface IfIndex
	PVID      Field[VLANIndex]
	Inferred  bool
}

func (s switchingDriver) pvidSources() []Symbol {
	switch {
	case s.vlans.source == ieeeDatabase:
		return []Symbol{ieeePVID, dot1qPvid}
	case s.platform == "layer3.voss":
		return []Symbol{dot1qPvid, rapidPVID}
	case s.Members == switching.RapidMembers:
		return []Symbol{rapidPVID, dot1qPvid}
	case s.platform == "layer3.extreme":
		return []Symbol{dot1qPvid, extremeUntagged}
	default:
		return []Symbol{dot1qPvid}
	}
}

// PVID selects a table separately from membership. A missing instance of
// a populated ingress table is not permission to try a different table.
func (c *Client) PVID(ctx context.Context, id IfIndex) (Sample[PortPVID], error) {
	if !portNumber(uint32(id)) {
		return Sample[PortPVID]{}, ErrMalformed
	}
	if err := c.CheckOpen(ctx); err != nil {
		return Sample[PortPVID]{}, err
	}
	ctx = c.Observation(ctx)
	s := c.strategy(ctx).switching
	sources := s.pvidSources()
	if len(sources) == 1 {
		out, _, err := c.standardPVID(ctx, id)
		return out, err
	}
	t := project(ctx, c.reader, sources[0], sources[1:]...)
	if t.primary == extremeUntagged {
		return t.extremePVID(ctx, id)
	}
	row := PortPVID{Source: t.primary, Interface: id}
	if t.primary == rapidPVID {
		row.Index = numberKey(uint32(id))
	} else if len(t.columns[t.primary].Data) > 0 {
		mapping := dot1dBasePortIfIndex
		if t.primary == ieeePVID {
			mapping = ieeePortInterface
		}
		t.load(ctx, mapping)
		if t.columns[mapping].Completion != Complete {
			t.issues = append(t.issues, ErrIncomplete)
		} else {
			row.Index = t.ingressIndex(mapping, id)
		}
	}
	if row.Index != "" {
		row.PVID = t.ingressVLAN(t.primary, row.Index)
	} else if t.rowIssue != nil {
		row.PVID.State = Invalid
	} else if len(t.issues) == 0 && t.columns[t.primary].Completion == Complete {
		row.PVID.State = Absent
	}
	result, err := t.finish([]PortPVID(nil))
	return Sample[PortPVID]{Data: row, Completion: result.Completion, ObservedAt: result.ObservedAt}, err
}

func (t *projection) ingressIndex(mapping Symbol, id IfIndex) Index {
	var key Index
	for k := range t.columns[mapping].Data {
		if t.number(mapping, k).Value != uint32(id) {
			continue
		}
		n := 1
		if mapping == ieeePortInterface {
			n = 2
		}
		parts, e := indexParts(k, n)
		if e != nil || parts[0] == 0 || parts[n-1] == 0 || key != "" {
			t.invalid(mapping, k)
			return ""
		}
		key = k
	}
	return key
}

// standardPVID also returns the exact bridge port used by AccessVLAN.
func (c *Client) standardPVID(ctx context.Context, id IfIndex) (Sample[PortPVID], Field[BridgePort], error) {
	sonic := c.strategy(ctx).switching.platform == "layer3.sonic"
	ports, err := c.bridgeColumn(ctx, dot1dBasePortIfIndex)
	out := Sample[PortPVID]{Data: PortPVID{Source: dot1qPvid, Interface: id}, Completion: ports.Completion, ObservedAt: ports.ObservedAt}
	if err != nil {
		return out, Field[BridgePort]{}, err
	}
	if ports.Completion != Complete {
		return out, Field[BridgePort]{}, ErrIncomplete
	}
	reverse, err := reversePorts(ports.Data, sonic)
	if err != nil {
		out.Data.PVID.State = Invalid
		out.Completion = Partial
		return out, Field[BridgePort]{State: Invalid}, errors.Join(ErrIncomplete, err)
	}
	port, ok := reverse[id]
	if !ok {
		out.Data.PVID.State = Absent
		return out, Field[BridgePort]{State: Absent}, nil
	}
	out.Data.Index = numberKey(uint32(port.Value))
	raw, err := c.accessCell(ctx, dot1qPvid, uint32(port.Value))
	if err != nil {
		out.Completion = Partial
		if model.Only(err, ErrUnsupported) {
			out.Completion = Unsupported
		}
	}
	out.Data.PVID = decodeIngress(dot1qPvid, raw, sonic)
	if out.Data.PVID.State == Invalid {
		out.Completion = Partial
		err = errors.Join(ErrIncomplete, err, ErrMalformed)
	}
	return out, port, err
}

func (t *projection) ingressVLAN(source Symbol, k Index) Field[VLANIndex] {
	v := decodeIngress(source, t.raw(source, k), t.bridgeResolver != nil)
	if v.State == Invalid {
		t.invalid(source, k)
	}
	return v
}

func decodeIngress(source Symbol, raw Field[Value], sonic bool) Field[VLANIndex] {
	if raw.State != Present {
		return Field[VLANIndex]{State: raw.State}
	}
	n, err := unsigned32(raw.Value)
	switch {
	case err != nil || source == rapidPVID && n > 4094:
		return Field[VLANIndex]{State: Invalid}
	case switching.ValidVLANIndex(n):
		return Field[VLANIndex]{State: Present, Value: VLANIndex(n)}
	case n == 0 && (source == ieeePVID || source == rapidPVID):
		return Field[VLANIndex]{State: Absent}
	case sonic && n == 0:
		return Field[VLANIndex]{State: Unknown}
	default:
		return Field[VLANIndex]{State: Invalid}
	}
}

func (t *projection) extremePVID(ctx context.Context, id IfIndex) (Sample[PortPVID], error) {
	rows, err := t.extremeMemberships(ctx)
	out := Sample[PortPVID]{Completion: rows.Completion, ObservedAt: rows.ObservedAt, Data: PortPVID{Interface: id, Source: extremeUntagged}}
	if err != nil || rows.Completion != Complete {
		return out, err
	}
	out.Data.PVID.State = Absent
	for _, row := range rows.Data {
		if row.Interface.Value != id || row.Untagged.State != Present || !row.Untagged.Value {
			continue
		}
		if out.Data.PVID.State == Present {
			out.Data.PVID = Field[VLANIndex]{State: Invalid}
			out.Data.Index = ""
			out.Data.Inferred = false
			out.Completion = Partial
			return out, errors.Join(ErrIncomplete, ErrMalformed)
		}
		out.Data.Index = row.Index
		out.Data.PVID = Field[VLANIndex]{State: Present, Value: row.VLAN}
		out.Data.Inferred = true
	}
	return out, nil
}
