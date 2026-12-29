package driver

import (
	"context"
	"errors"
	"strconv"

	"github.com/gatework/snmp/internal/query"
)

const (
	isidVLAN         Symbol = "RAPID-CITY::rcVlanPlsbIsid"
	isidPortType     Symbol = "RAPID-CITY::rcIsidInterfaceType"
	isidPortVLAN     Symbol = "RAPID-CITY::rcIsidInterfaceVlan"
	isidCustomerVLAN Symbol = "RAPID-CITY::rcIsidInterfaceCvid"
	mltIndex         Symbol = "RAPID-CITY::rcMltIfIndex"
	mltMembers       Symbol = "RAPID-CITY::rcMltPortMembers"
)

func (c *Client) isidBindings(ctx context.Context) (Sample[[]ServiceBinding], error) {
	rows := Sample[[]ServiceBinding]{ObservedAt: c.SnapshotTime(), Completion: Complete}
	var issues []error
	collect := func(sym Symbol) map[Index]Field[uint32] {
		col, err := query.ReadColumn(ctx, c.reader, c.Directory, query.Column[uint32]{Symbol: sym, Decode: unsigned32})
		if err != nil {
			issues = append(issues, err)
		}
		return col.Data
	}
	vlans := collect(isidVLAN)
	for _, idx := range SortedIndices(vlans) {
		id := vlans[idx]
		if id.State != Present || id.Value == 0 {
			continue
		}
		n, err := strconv.ParseUint(string(idx), 10, 12)
		if err != nil || n == 0 || n > 4094 || id.Value > 16777215 {
			issues = append(issues, ErrMalformed)
			continue
		}
		rows.Data = append(rows.Data, ServiceBinding{Key: idx, Source: isidVLAN, ISID: id.Value, VLAN: uint32(n)})
	}
	types := collect(isidPortType)
	if len(types) > 0 {
		ports := isidPorts{types: types, vlans: vlans, portVLAN: collect(isidPortVLAN), customer: collect(isidCustomerVLAN)}
		members, err := c.mltInterfaces(ctx, collect(mltIndex))
		if err != nil {
			issues = append(issues, err)
		}
		bindings, e := ports.expand(members)
		if e != nil {
			issues = append(issues, e)
		}
		rows.Data = append(rows.Data, bindings...)
	}
	if len(issues) > 0 {
		rows.Completion = Partial
		return rows, errors.Join(ErrIncomplete, errors.Join(issues...))
	}
	return rows, nil
}

type isidPorts struct {
	types, vlans, portVLAN, customer map[Index]Field[uint32]
}

func (p isidPorts) expand(mlts map[IfIndex][]IfIndex) ([]ServiceBinding, error) {
	var rows []ServiceBinding
	var err error
	for _, k := range SortedIndices(p.types) {
		if p.types[k].State != Present {
			continue
		}
		arcs, e := indexParts(k, 2)
		if e != nil || arcs[0] == 0 || arcs[0] > 2147483647 || arcs[1] == 0 || arcs[1] > 16777215 {
			err = ErrMalformed
			continue
		}
		id := arcs[1]
		vlan := p.portVLAN[k].Value
		if vlan == 0 && p.customer[k].Value <= 4094 {
			vlan = p.customer[k].Value
		}
		if vlan > 4094 {
			err = ErrMalformed
			continue
		}
		if vlan != 0 && p.vlans[numberKey(vlan)].Value == id {
			continue
		}
		master := IfIndex(arcs[0])
		ports := mlts[master]
		if len(ports) == 0 {
			ports = []IfIndex{master}
		}
		for _, port := range ports {
			rows = append(rows, ServiceBinding{Key: k, Source: isidPortType, ISID: id, VLAN: vlan, Interface: port})
		}
	}
	return rows, err
}

// RAPID-CITY indexes the bitmap by ifIndex starting at bit zero, unlike
// the BRIDGE-MIB port bitmap where bit zero corresponds to bridge port one.
func (c *Client) mltInterfaces(ctx context.Context, masters map[Index]Field[uint32]) (map[IfIndex][]IfIndex, error) {
	dir := c.Directory
	ports, err := query.ReadColumn(ctx, c.reader, dir, query.Column[[]BridgePort]{Symbol: mltMembers, Decode: PortList})
	if err != nil || len(masters) == 0 {
		return nil, err
	}
	indices, err := query.ReadColumn(ctx, c.reader, dir, query.Column[uint32]{Symbol: ifIndex, Decode: unsigned32})
	if err != nil {
		return nil, err
	}
	members := make(map[IfIndex][]IfIndex)
	for key, master := range masters {
		if master.State != Present || master.Value == 0 {
			continue
		}
		for _, bit := range ports.Data[key].Value {
			id := IfIndex(bit - 1)
			if id == 0 || indices.Data[numberKey(uint32(id))].Value != uint32(id) {
				continue
			}
			members[IfIndex(master.Value)] = append(members[IfIndex(master.Value)], id)
		}
	}
	return members, nil
}
