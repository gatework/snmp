package driver

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
)

const (
	cienaPSStatus Symbol = "WWP-LEOS-CHASSIS-MIB::wwpLeosChassisPowerSupplyState"
	cienaPSType   Symbol = "WWP-LEOS-CHASSIS-MIB::wwpLeosChassisPowerSupplyType"
	dellPSStatus  Symbol = "RADLAN-HWENVIROMENT::rlEnvMonSupplyState"
	dellPSType    Symbol = "RADLAN-HWENVIROMENT::rlEnvMonSupplySource"
	os10PSStatus  Symbol = "DELLEMC-OS10-CHASSIS-MIB::os10PowerSupplyOperStatus"
	os10PSType    Symbol = "DELLEMC-OS10-CHASSIS-MIB::os10PowerSupplyType"
)

func (q *environmentQuery) powerSupplies(ctx context.Context) (supplies [2]PowerSupply) {
	switch q.id {
	case "layer3.ciena":
		states := q.load(ctx, environmentSource{symbol: cienaPSStatus})
		kinds := q.load(ctx, environmentSource{symbol: cienaPSType})
		for i := range supplies {
			key := numberKey(uint32(i + 1))
			supplies[i] = PowerSupply{Status: states.cell(key), Type: kinds.cell(key)}
		}
	case "layer3.dell":
		return q.dellSupplies(ctx)
	default:
		for i := range supplies {
			supplies[i].Status = q.metric(ctx, firstSupplyState+environmentMetric(i))
			supplies[i].Type = q.metric(ctx, firstSupplyType+environmentMetric(i))
		}
	}
	return supplies
}

func (q *environmentQuery) supply(ctx context.Context, n int, kind bool) (string, bool) {
	if q.id == "layer3.alcatellucent" {
		return q.alcatelPower(ctx, n, kind), true
	}
	if kind {
		return "", false
	}
	return q.powerState(ctx, n)
}

func (q *environmentQuery) powerState(ctx context.Context, n int) (string, bool) {
	switch q.id {
	case "layer1.cyclades":
		return q.cycladesPower(ctx, n), true
	case "layer2.aironet":
		if n == 1 {
			return q.aironetPower(ctx), true
		}
	case "layer2.hp", "layer2.hp4000":
		return q.hpSensor(ctx, n), true
	case "layer3.alteonad":
		return q.alteonPower(ctx, n), true
	case "layer3.altiga":
		alarm3 := [2]Symbol{"ALTIGA-HARDWARE-STATS-MIB::alHardwarePs1Voltage3vAlarm", "ALTIGA-HARDWARE-STATS-MIB::alHardwarePs2Voltage3vAlarm"}
		alarm5 := [2]Symbol{"ALTIGA-HARDWARE-STATS-MIB::alHardwarePs1Voltage5vAlarm", "ALTIGA-HARDWARE-STATS-MIB::alHardwarePs2Voltage5vAlarm"}
		var alarms []string
		if alarm := q.altigaAlarm(ctx, alarm3[n-1]); alarm != "" {
			alarms = append(alarms, "3V: "+alarm)
		}
		if alarm := q.altigaAlarm(ctx, alarm5[n-1]); alarm != "" {
			alarms = append(alarms, "5V: "+alarm)
		}
		return strings.Join(alarms, ", "), true
	case "layer3.extreme":
		return q.extremePower(ctx, n), true
	case "layer3.huawei":
		return q.huaweiPower(ctx, n), true
	case "layer3.lantronix":
		sym := [2]Symbol{"LANTRONIX-SLC-MIB::slcDevPowerSupplyA", "LANTRONIX-SLC-MIB::slcDevPowerSupplyB"}
		return q.scalar(ctx, sym[n-1]), true
	case "layer3.mikrotik":
		return q.routerPower(ctx, n), true
	case "layer3.timetra":
		return q.timetraPower(ctx, n), true
	}
	return "", false
}

func (q *environmentQuery) cycladesPower(ctx context.Context, n int) string {
	for _, pair := range [][2]Symbol{
		{"ACS-MIB::acsPowerSupplyStatePw1", "ACS-MIB::acsPowerSupplyStatePw2"},
		{"ACS8000-MIB::acsPowerSupplyStatePw1", "ACS8000-MIB::acsPowerSupplyStatePw2"},
		{"CYCLADES-ACS5K-SYS-MIB::cyACS5KPw1", "CYCLADES-ACS5K-SYS-MIB::cyACS5KPw2"},
		{"CYCLADES-ACS-SYS-MIB::cyACSPw1", "CYCLADES-ACS-SYS-MIB::cyACSPw2"},
	} {
		if state := q.scalar(ctx, pair[n-1]); envTruthy(state) {
			return state
		}
	}
	return ""
}

func (q *environmentQuery) aironetPower(ctx context.Context) string {
	level := q.scalar(ctx, "CISCO-POE-PD-MIB::cpoePdCurrentPowerLevel")
	if level == "" {
		return ""
	}
	mw := q.instance(ctx, "CISCO-POE-PD-MIB::cpoePdSupportedPower", Index(level))
	desc := q.instance(ctx, "CISCO-POE-PD-MIB::cpoePdSupportedPowerMode", Index(level))
	value, err := strconv.ParseUint(mw, 10, 32)
	if err != nil {
		return ""
	}
	return fmt.Sprintf("%.2fW (%s)", float64(value)*0.001, desc)
}

func (q *environmentQuery) alcatelPower(ctx context.Context, n int, kind bool) string {
	classes := q.table(ctx, "ENTITY-MIB::entPhysicalClass")
	if classes == nil || q.gap != Absent {
		return ""
	}
	// The historical comparison is lexical even though the keys are numbers.
	for _, i := range slices.Sorted(maps.Keys(classes)) {
		if classes[i] != "powerSupply" {
			continue
		}
		n--
		if n > 0 {
			continue
		}
		if kind {
			return q.instance(ctx, "ENTITY-MIB::entPhysicalDescr", i)
		}
		table := q.table(ctx, "ALCATEL-IND1-CHASSIS-MIB::chasEntPhysOperStatus")
		if len(table) == 0 {
			return q.uncertain("AOS 8 chassis status has no verified MIB")
		}
		return table[i]
	}
	if kind {
		return "none"
	}
	return "not present"
}

func (q *environmentQuery) alteonPower(ctx context.Context, n int) string {
	old := [2]Symbol{"ALTEON-TIGON-SWITCH-MIB::hwPowerSupplyStatus", "ALTEON-TIGON-SWITCH-MIB::hwRedundantPSStatus"}
	if value := q.scalar(ctx, old[n-1]); envTruthy(value) {
		return value
	}
	state := q.scalar(ctx, "ALTEON-CHEETAH-SWITCH-MIB::hwPowerSupplyStatus")
	if n == 1 && state == "singlePowerSupplyOk" || n == 2 && state == "doublePowerSupplyOk" {
		return "ok"
	}
	if n == 1 && state == "firstPowerSupplyFailed" || n == 2 && state == "secondPowerSupplyFailed" {
		return "failed"
	}
	return ""
}

func (q *environmentQuery) altigaAlarm(ctx context.Context, sym Symbol) string {
	switch q.scalar(ctx, sym) {
	case "true":
		return "FAIL"
	case "false":
		return "OK"
	case "":
		return ""
	default:
		return "(n/a)"
	}
}

// RADLAN and OS10 have separate index spaces. Choose one family, then
// rank the union of its raw indices so a missing type cannot shift slots.
func (q *environmentQuery) dellSupplies(ctx context.Context) (supplies [2]PowerSupply) {
	states := q.load(ctx, environmentSource{symbol: dellPSStatus})
	kinds := q.load(ctx, environmentSource{symbol: dellPSType})
	if states.empty() && kinds.empty() {
		states = q.load(ctx, environmentSource{symbol: os10PSStatus})
		kinds = q.load(ctx, environmentSource{symbol: os10PSType})
	}
	keys := make(map[Index]struct{}, len(states.cells))
	for k := range states.cells {
		keys[k] = struct{}{}
	}
	for k := range kinds.cells {
		keys[k] = struct{}{}
	}
	ordered := SortedIndices(keys)
	for i := range supplies {
		if i < len(ordered) {
			k := ordered[i]
			supplies[i] = PowerSupply{Status: states.cell(k), Type: kinds.cell(k)}
		} else if (states.completion == Complete || states.completion == Unsupported) &&
			(kinds.completion == Complete || kinds.completion == Unsupported) {
			supplies[i] = PowerSupply{Status: states.cell(""), Type: kinds.cell("")}
		}
	}
	return supplies
}

func extremeOK(value string) string {
	switch value {
	case "true":
		return "OK"
	case "false":
		return "Not OK"
	}
	return value
}

func (q *environmentQuery) extremePower(ctx context.Context, n int) string {
	value := q.instance(ctx, "EXTREME-SYSTEM-MIB::extremePowerSupplyStatus", Index(strconv.Itoa(n)))
	if !envTruthy(value) {
		if n == 1 {
			return extremeOK(q.scalar(ctx, "EXTREME-SYSTEM-MIB::extremePrimaryPowerOperational"))
		}
		value = q.scalar(ctx, "EXTREME-SYSTEM-MIB::extremeRedundantPowerStatus")
	}
	value = strings.TrimPrefix(value, "present")
	if strings.HasPrefix(strings.ToLower(value), "not") {
		return "Not " + value[3:]
	}
	return value
}

func (q *environmentQuery) huaweiPower(ctx context.Context, n int) string {
	states := q.table(ctx, "HUAWEI-ENTITY-EXTENT-MIB::hwEntityPwrState")
	descriptions := q.table(ctx, "HUAWEI-ENTITY-EXTENT-MIB::hwEntityPwrDesc")
	var labels []string
	for _, i := range slices.Sorted(maps.Keys(states)) {
		slot, num, _ := strings.Cut(string(i), ".")
		if num != strconv.Itoa(n) {
			continue
		}
		name := descriptions[i]
		if !envTruthy(name) {
			name = "Slot " + slot + ",PS " + num
		}
		labels = append(labels, name+": "+states[i])
	}
	return strings.Join(labels, ", ")
}

func (q *environmentQuery) timetraPower(ctx context.Context, n int) string {
	sources := [2]Symbol{"TIMETRA-CHASSIS-MIB::tmnxChassisPowerSupply1Status", "TIMETRA-CHASSIS-MIB::tmnxChassisPowerSupply2Status"}
	table := q.table(ctx, sources[n-1])
	var labels []string
	for _, k := range slices.Sorted(maps.Keys(table)) {
		chassis, num, _ := strings.Cut(string(k), ".")
		labels = append(labels, "Chassis "+chassis+" PS "+num+": "+timetraState(table[k]))
	}
	return strings.Join(labels, ", ")
}
