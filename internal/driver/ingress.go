package driver

import (
	"context"
	"errors"

	"github.com/gatework/snmp/internal/model"
)

type ingressRows = map[IfIndex]PortPVID

// EndpointVLANs reads the independent ingress and egress views together.
// Share even interrupted columns within this projection. A second walk
// could otherwise replace the original failure with a later observation.
func (c *Client) EndpointVLANs(ctx context.Context) (Sample[[]Membership], Sample[ingressRows], error) {
	ctx = c.Observation(ctx)
	t := c.membershipProjection(ctx)
	memberships, err := t.memberships(ctx)
	ingress := &projection{reader: t.reader, bridgeResolver: t.bridgeResolver, columns: t.columns, observed: t.observed}
	ingress.selectIngress(ctx, c.strategy(ctx).switching.pvidSources())
	var ports Sample[ingressRows]
	var issue error
	if ingress.primary == extremeUntagged && (t.primary == extremeUntagged || t.primary == extremeTagged) {
		ports, issue = inferIngress(memberships, err)
	} else {
		ports, issue = ingress.ingressRows(ctx)
	}
	if ports.Completion == Unsupported && model.Only(issue, ErrUnsupported) {
		issue = nil
	}
	return memberships, ports, errors.Join(err, issue)
}

func (t *projection) selectIngress(ctx context.Context, sources []Symbol) {
	for _, sym := range sources {
		col, loaded := t.columns[sym]
		var err error
		if !loaded {
			col, err = t.fetch(ctx, sym)
		}
		if t.primary == "" || col.Completion != Unsupported {
			t.primary = sym
		}
		unavailable := col.Completion == Unsupported && len(col.Data) == 0 && (err == nil || model.Only(err, ErrUnsupported))
		if !unavailable && (col.Completion != Complete || err != nil) {
			t.issues = append(t.issues, errors.Join(ErrIncomplete, err))
			return
		}
		if len(col.Data) != 0 {
			return
		}
	}
}

func (t *projection) ingressRows(ctx context.Context) (Sample[ingressRows], error) {
	if t.primary == extremeUntagged {
		return inferIngress(t.extremeMemberships(ctx))
	}
	rows := make(ingressRows, len(t.columns[t.primary].Data))
	if len(t.columns[t.primary].Data) > 0 {
		if t.primary == rapidPVID {
			for _, k := range t.keys() {
				id, err := ParseIfIndex(k)
				if err != nil {
					t.invalid(t.primary, k)
					continue
				}
				rows[id] = PortPVID{Source: t.primary, Index: k, Interface: id, PVID: t.ingressVLAN(t.primary, k)}
			}
		} else {
			t.mappedIngress(ctx, rows)
		}
	}
	status, err := t.outcome(len(rows) > 0)
	return Sample[ingressRows]{Data: rows, Completion: status, ObservedAt: t.observed}, err
}

// Establish uniqueness over the entire mapping, even when one of two
// aliases has no ingress value. A partial mapping cannot prove uniqueness.
func (t *projection) mappedIngress(ctx context.Context, rows ingressRows) {
	mapping := dot1dBasePortIfIndex
	if t.primary == ieeePVID {
		mapping = ieeePortInterface
	}
	t.load(ctx, mapping)
	col := t.columns[mapping]
	if col.Completion != Complete || len(col.Data) == 0 {
		t.issues = append(t.issues, ErrIncomplete)
		return
	}
	for k := range t.columns[t.primary].Data {
		if _, ok := col.Data[k]; !ok {
			t.issues = append(t.issues, ErrIncomplete)
			break
		}
	}
	for _, k := range SortedIndices(col.Data) {
		var id Field[IfIndex]
		if mapping == ieeePortInterface {
			parts, e := indexParts(k, 2)
			if e != nil || parts[0] == 0 || parts[1] == 0 {
				t.invalid(mapping, k)
				continue
			}
			id = t.componentInterface(parts[0], parts[1])
		} else {
			id = t.port(mapping, k)
		}
		if id.State != Present {
			continue
		}
		if _, dup := rows[id.Value]; dup {
			t.invalid(mapping, k)
			rows[id.Value] = PortPVID{Source: t.primary, Interface: id.Value, PVID: Field[VLANIndex]{State: Invalid}}
			continue
		}
		rows[id.Value] = PortPVID{Source: t.primary, Interface: id.Value, Index: k, PVID: t.ingressVLAN(t.primary, k)}
	}
}

// Only a complete, unambiguous untagged membership can suggest an EXOS
// ingress VLAN. Preserve the inference marker separately from the value.
func inferIngress(rows Sample[[]Membership], err error) (Sample[ingressRows], error) {
	out := Sample[ingressRows]{Completion: rows.Completion, ObservedAt: rows.ObservedAt, Data: make(ingressRows)}
	if err != nil || rows.Completion != Complete {
		return out, err
	}
	for _, row := range rows.Data {
		if row.Interface.State != Present || row.Untagged.State != Present || !row.Untagged.Value {
			continue
		}
		id := row.Interface.Value
		if _, ok := out.Data[id]; ok {
			out.Data[id] = PortPVID{Source: extremeUntagged, Interface: id, PVID: Field[VLANIndex]{State: Invalid}}
			out.Completion = Partial
			err = errors.Join(ErrIncomplete, ErrMalformed)
			continue
		}
		out.Data[id] = PortPVID{Source: extremeUntagged, Interface: id, Index: row.Index, PVID: Field[VLANIndex]{State: Present, Value: row.VLAN}, Inferred: true}
	}
	return out, err
}
