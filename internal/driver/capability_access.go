package driver

import (
	"context"
	"regexp"
	"strconv"
	"strings"

	"github.com/gatework/snmp/internal/ports"
	"github.com/gatework/snmp/internal/query"
)

// PowerPort reports PSE port data. Class is the IEEE class number. Group
// power is shared across ports and must not be added once per port.
type PowerPort = ports.PowerPort

// Power collects POWER-ETHERNET-MIB or the discovered vendor's PoE rows.
func (c *Client) Power(ctx context.Context) (Sample[[]PowerPort], error) {
	ctx = c.operation(ctx)
	strategy := c.strategy(ctx).power
	var alternatives []Symbol
	switch strategy.extension {
	case mtStatus, aluDetection:
		alternatives = []Symbol{strategy.extension}
	}
	t := project(ctx, c.reader, strategy.source, alternatives...)
	switch t.primary {
	case hwPoePortPowerStatus:
		return t.huaweiPower(ctx)
	case tpStatus, mtStatus, arubaPowerState, foundryPowerPort:
		return t.vendorPower(ctx)
	default:
		return t.psePower(ctx, strategy)
	}
}

func (t *projection) psePower(ctx context.Context, strategy powerDriver) (Sample[[]PowerPort], error) {
	admin, class, capacity, used := pethPsePortAdminEnable, pethPsePortPowerClassifications, pethMainPsePower, pethMainPseConsumptionPower
	if t.primary == aluDetection {
		admin, class, capacity, used = aluAdmin, aluClass, aluCapacity, aluConsumption
	}
	t.load(ctx, admin, class, capacity, used)
	mapping := t.pseInterfaces(ctx, strategy.id)
	var labels map[uint32]string
	if t.primary == aluDetection {
		labels = t.enumLabels(t.primary)
	}
	var interfaces map[uint32]Field[IfIndex]
	var negotiated map[IfIndex]Field[uint32]
	if strategy.extension == cpeExtPsePortPwrConsumption {
		t.load(ctx, cpeExtPsePortPwrConsumption, cpeExtPsePortEntPhyIndex, entAliasMappingIdentifier, cdpCachePowerConsumption)
		interfaces, negotiated = t.ciscoPower()
	}
	var rows []PowerPort
	for _, k := range t.keys() {
		p, err := indexParts(k, 2)
		if err != nil || !portNumber(p[0]) || !portNumber(p[1]) {
			t.invalid(t.primary, k)
			continue
		}
		row := PowerPort{Key: k, Source: t.primary, Group: p[0], Port: p[1],
			Admin: t.number(admin, k), Detection: t.number(t.primary, k), Class: t.pseClass(class, k),
			GroupWatts: t.number(capacity, numberKey(p[0])), GroupUsedWatts: t.number(used, numberKey(p[0])),
			Milliwatts: t.number(cpeExtPsePortPwrConsumption, k),
		}
		row.Interface = mapping[k]
		if t.primary == aluDetection {
			row.VendorStatus = t.enumLabel(t.primary, k, labels)
			row.Detection = ports.Detection(row.VendorStatus)
		}
		row.ClassLimitMilliwatts = ports.ClassLimit(row.Detection, row.Class)
		if id := t.number(cpeExtPsePortEntPhyIndex, k); id.State == Present {
			row.Interface = interfaces[id.Value]
			if row.Interface.State == Present {
				row.NegotiatedMilliwatts = negotiated[row.Interface.Value]
			}
		}
		rows = append(rows, row)
	}
	return t.finish(rows)
}

func (t *projection) ciscoPower() (map[uint32]Field[IfIndex], map[IfIndex]Field[uint32]) {
	interfaces := make(map[uint32]Field[IfIndex])
	for id, aliases := range t.entityAliases() {
		for _, alias := range aliases {
			if alias.Logical == 0 {
				interfaces[id] = Field[IfIndex]{State: Present, Value: alias.Interface}
			}
		}
	}
	negotiated := make(map[IfIndex]Field[uint32])
	for _, k := range SortedIndices(t.columns[cdpCachePowerConsumption].Data) {
		p, err := indexParts(k, 2)
		if err != nil || !portNumber(p[0]) {
			t.invalid(cdpCachePowerConsumption, k)
			continue
		}
		idx := IfIndex(p[0])
		v := t.number(cdpCachePowerConsumption, k)
		if old, exists := negotiated[idx]; exists && v != old {
			t.invalid(cdpCachePowerConsumption, k)
			v = Field[uint32]{State: Invalid}
		}
		negotiated[idx] = v
	}
	return interfaces, negotiated
}

var slotInPort = regexp.MustCompile(`([0-9]+)(/[0-9]+){2,3}$`)

func (t *projection) huaweiPower(ctx context.Context) (Sample[[]PowerPort], error) {
	t.load(ctx, hwPoePortEnable, hwPoePortPdClass, hwPoePortConsumingPower, hwPhysicalPortInSlot, ifDescr)
	var rows []PowerPort
	for _, k := range t.keys() {
		i, err := ParseIfIndex(k)
		if err != nil {
			t.invalid(t.primary, k)
			continue
		}
		row := PowerPort{Key: k, Source: t.primary, Port: uint32(i), Interface: Field[IfIndex]{State: Present, Value: i},
			Admin: t.number(hwPoePortEnable, k), VendorStatus: t.text(t.primary, k), Class: t.number(hwPoePortPdClass, k),
			Milliwatts: t.number(hwPoePortConsumingPower, k),
		}
		if slot := t.number(hwPhysicalPortInSlot, k); slot.State == Present {
			row.Group = slot.Value
		} else if m := slotInPort.FindStringSubmatch(t.text(ifDescr, k).Value); m != nil {
			slotNumber, err := strconv.ParseUint(m[1], 10, 32)
			if err != nil {
				t.invalid(ifDescr, k)
			} else {
				row.Group = uint32(slotNumber)
			}
		}
		status := strings.ToLower(row.VendorStatus.Value)
		switch {
		case strings.Contains(status, "disabled"):
			row.Detection = Field[uint32]{State: Present, Value: 1}
		case strings.Contains(status, "powering"), strings.Contains(status, "power-ready"), strings.Contains(status, "detecting"):
			row.Detection = Field[uint32]{State: Present, Value: 2}
		case strings.Contains(status, "powered"):
			row.Detection = Field[uint32]{State: Present, Value: 3}
			row.ClassLimitMilliwatts = ports.ClassLimit(row.Detection, row.Class)
		case strings.Contains(status, "fault"):
			row.Detection = Field[uint32]{State: Present, Value: 4}
		}
		rows = append(rows, row)
	}
	return t.finish(rows)
}

// AccessPort uses the IEEE8021-PAE-MIB InterfaceIndex syntax.
type AccessPort = ports.AccessPort

// AccessState reads IEEE8021-PAE-MIB authentication and authorization status.
func (c *Client) AccessState(ctx context.Context) (Sample[[]AccessPort], error) {
	ctx = c.operation(ctx)
	t := c.projectLeaf(ctx, dot1xAuthPaeState, query.Selection{})
	if t.hasPrimaryRow() {
		t.loadSelection(ctx, dot1xAuthAuthControlledPortStatus, query.Selection{})
	}
	var rows []AccessPort
	for _, k := range t.keys() {
		p, err := indexParts(k, 1)
		if err != nil || !portNumber(p[0]) {
			t.invalid(t.primary, k)
			continue
		}
		rows = append(rows, AccessPort{Interface: IfIndex(p[0]), Port: p[0], AuthenticatorState: t.number(t.primary, k),
			ControlledPortStatus: t.number(dot1xAuthAuthControlledPortStatus, k)})
	}
	return t.finish(rows)
}
