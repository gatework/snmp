package driver

import (
	"context"
	"math"

	"github.com/gatework/snmp/internal/ports"
)

// A complete ifDescr walk is required to prove a unique physical-port match.
// Keep the PSE row even when there is no corresponding IF-MIB entry.
func (t *projection) pseInterfaces(ctx context.Context, id string) map[Index]Field[IfIndex] {
	var key func(string) Index
	switch id {
	case "layer2.tplink":
		key = ports.TPLinkPSE
	case "layer3.juniper":
		key = ports.JuniperPSE
	default:
		return nil
	}
	t.load(ctx, ifDescr)
	if t.columns[ifDescr].Completion != Complete {
		return nil
	}
	out := make(map[Index]Field[IfIndex])
	for _, k := range SortedIndices(t.columns[ifDescr].Data) {
		port := key(t.text(ifDescr, k).Value)
		if _, match := t.columns[t.primary].Data[port]; !match {
			continue
		}
		i, err := ParseIfIndex(k)
		if _, seen := out[port]; seen || err != nil {
			t.invalid(ifDescr, k)
			out[port] = Field[IfIndex]{State: Invalid}
			continue
		}
		out[port] = Field[IfIndex]{State: Present, Value: i}
	}
	return out
}

func (t *projection) vendorPower(ctx context.Context) (Sample[[]PowerPort], error) {
	var mapping map[Index]Field[IfIndex]
	status := t.primary
	switch t.primary {
	case tpStatus:
		t.load(ctx, tpAdmin, tpClass, tpPower, tpLimit)
		mapping = t.pseInterfaces(ctx, "layer2.tplink")
	case mtStatus:
		t.load(ctx, mtPower, ifIndex)
	case arubaPowerState:
		t.load(ctx, arubaAdmin, arubaPowerReason, arubaClass, arubaAllocation, arubaDraw)
	case foundryPowerPort:
		status = foundryAdmin
		t.load(ctx, foundryAdmin, foundryDraw, foundryClass, foundryPDClass, foundryLimit)
	}
	labels := t.enumLabels(status)
	var reasons map[uint32]string
	if t.primary == arubaPowerState {
		reasons = t.enumLabels(arubaPowerReason)
	}
	var rows []PowerPort
	for _, k := range t.keys() {
		i, err := ParseIfIndex(k)
		if err != nil {
			t.invalid(t.primary, k)
			continue
		}
		row := PowerPort{Key: k, Source: t.primary, Port: uint32(i), Interface: mapping[k], VendorStatus: t.enumLabel(status, k, labels)}
		row.Detection = ports.Detection(row.VendorStatus)
		switch t.primary {
		case tpStatus:
			t.tpLinkPower(&row)
		case mtStatus:
			t.mikrotikPower(&row)
		case arubaPowerState:
			t.arubaPower(&row, reasons)
		case foundryPowerPort:
			if row.VendorStatus.Value == "other" {
				continue
			}
			t.foundryPower(&row)
		}
		row.ClassLimitMilliwatts = ports.ClassLimit(row.Detection, row.Class)
		rows = append(rows, row)
	}
	return finishProjection(t, rows)
}

func (t *projection) deciwatts(sym Symbol, k Index) Field[uint32] {
	v := t.number(sym, k)
	if v.Value > math.MaxUint32/100 {
		t.invalid(sym, k)
		return Field[uint32]{State: Invalid}
	}
	v.Value *= 100
	return v
}

func (t *projection) tpLinkPower(row *PowerPort) {
	k := row.Key
	row.Admin = t.number(tpAdmin, k)
	if row.Admin.State == Present {
		switch row.Admin.Value {
		case 0:
			row.Admin.Value = 2
			row.Detection = Field[uint32]{State: Present, Value: 1}
		case 1:
			if row.VendorStatus.Value == "off" {
				row.Detection = Field[uint32]{State: Present, Value: 2}
			}
		default:
			row.Admin = Field[uint32]{State: Invalid}
			t.invalid(tpAdmin, k)
		}
	}
	row.Class = t.pseClass(tpClass, k)
	row.Milliwatts = t.deciwatts(tpPower, k)
	row.ConfiguredLimitMilliwatts = t.deciwatts(tpLimit, k)
}

func (t *projection) mikrotikPower(row *PowerPort) {
	k := row.Key
	// The vendor's interface index uses ObjectIndex. Require the matching
	// IF-MIB row rather than assuming every vendor index is an ifIndex.
	if idx := t.port(ifIndex, k); idx.State == Present && uint32(idx.Value) == row.Port {
		row.Interface = idx
	}
	row.Milliwatts = t.deciwatts(mtPower, k)
	if row.VendorStatus.Value == "disabled" {
		row.Admin = Field[uint32]{State: Present, Value: 2}
	}
}

func (t *projection) arubaPower(row *PowerPort, reasons map[uint32]string) {
	k := row.Key
	// wlsxPsePortIndex identifies a PSE, with no guaranteed IF-MIB relation.
	row.Admin = t.number(arubaAdmin, k)
	if row.VendorStatus.Value == "off" {
		if reason := t.enumLabel(arubaPowerReason, k, reasons); reason.State == Present {
			row.VendorStatus = reason
			row.Detection = ports.Detection(reason)
		}
		if row.Admin.State == Present && row.Admin.Value == 2 {
			row.Detection = Field[uint32]{State: Present, Value: 1}
		}
	}
	row.Class = t.pseClass(arubaClass, k)
	row.AllocatedMilliwatts = t.number(arubaAllocation, k)
	row.Milliwatts = t.number(arubaDraw, k)
}

func (t *projection) foundryPower(row *PowerPort) {
	k := row.Key
	row.Interface = t.port(foundryPowerPort, k)
	if row.Interface.State == Present && uint32(row.Interface.Value) != row.Port {
		t.invalid(foundryPowerPort, k)
		row.Interface = Field[IfIndex]{State: Invalid}
	}
	row.Milliwatts = t.number(foundryDraw, k)
	row.ConfiguredLimitMilliwatts = t.number(foundryLimit, k)
	row.ConfiguredClass = t.number(foundryClass, k)
	if row.ConfiguredClass.State == Present && row.ConfiguredClass.Value == 0 {
		row.ConfiguredClass = Field[uint32]{}
	}
	row.Class = t.number(foundryPDClass, k)
	switch row.VendorStatus.Value {
	case "disable":
		row.Admin = Field[uint32]{State: Present, Value: 2}
		row.Detection = Field[uint32]{State: Present, Value: 1}
	case "enable", "enableLegacyDevice":
		row.Admin = Field[uint32]{State: Present, Value: 1}
		if row.Milliwatts.Value > 0 {
			row.Detection = Field[uint32]{State: Present, Value: 3}
		}
	}
}

// POWER-ETHERNET-MIB, its ALU draft, and WLSX-POE-MIB encode class0
// through class4 as 1 through 5. TP-Link uses the class number directly.
func (t *projection) pseClass(sym Symbol, k Index) Field[uint32] {
	v := t.number(sym, k)
	if v.State != Present {
		return v
	}
	if (sym == tpClass && v.Value == 7) || (sym == arubaClass && v.Value == 0) {
		return Field[uint32]{}
	}
	if sym == tpClass {
		if v.Value <= 4 {
			return v
		}
	} else if v.Value >= 1 && v.Value <= 5 {
		v.Value--
		return v
	}
	t.invalid(sym, k)
	return Field[uint32]{State: Invalid}
}
