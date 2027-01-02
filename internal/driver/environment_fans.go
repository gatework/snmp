package driver

import (
	"context"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

func (q *environmentQuery) fans(ctx context.Context) (string, bool) {
	switch q.id {
	case "layer2.hp", "layer2.hp4000":
		return q.hpSensor(ctx, 0), true
	case "layer3.altiga":
		var labels []string
		for i, sym := range []Symbol{"ALTIGA-HARDWARE-STATS-MIB::alHardwareFan1RpmAlarm", "ALTIGA-HARDWARE-STATS-MIB::alHardwareFan2RpmAlarm", "ALTIGA-HARDWARE-STATS-MIB::alHardwareFan3RpmAlarm"} {
			if alarm := q.altigaAlarm(ctx, sym); alarm != "" {
				labels = append(labels, fmt.Sprintf("Fan %d: %s", i+1, alarm))
			}
		}
		return strings.Join(labels, ", "), true
	case "layer3.arubacx":
		return q.arubaFans(ctx), true
	case "layer3.c4000", "layer3.f5", "layer3.extreme":
		return q.numberedFans(ctx), true
	case "layer3.ciena":
		return q.cienaFans(ctx), true
	case "layer3.dell":
		return q.dellFans(ctx), true
	case "layer3.huawei":
		return q.huaweiFans(ctx), true
	case "layer3.mikrotik":
		return q.routerFans(ctx), true
	case "layer3.timetra":
		return q.timetraFans(ctx), true
	}
	return "", false
}

func (q *environmentQuery) arubaFans(ctx context.Context) string {
	names := q.table(ctx, "ARUBAWIRED-FAN-MIB::arubaWiredFanName")
	states := q.table(ctx, "ARUBAWIRED-FAN-MIB::arubaWiredFanState")
	var labels []string
	for _, k := range slices.Sorted(maps.Keys(names)) {
		value, ok := states[k]
		if !ok {
			value = "n/a"
		}
		labels = append(labels, names[k]+": "+value)
	}
	return strings.Join(labels, ", ")
}

func (q *environmentQuery) numberedFans(ctx context.Context) string {
	var states, descriptions envValues
	switch q.id {
	case "layer3.c4000":
		states = q.table(ctx, "CISCO-ENVMON-MIB::ciscoEnvMonFanState")
		descriptions = q.table(ctx, "CISCO-ENVMON-MIB::ciscoEnvMonFanStatusDescr")
	case "layer3.extreme":
		states = q.table(ctx, "EXTREME-SYSTEM-MIB::extremeFanOperational")
	case "layer3.f5":
		states = q.table(ctx, "F5-BIGIP-SYSTEM-MIB::sysChassisFanStatus")
	}
	var labels []string
	for _, k := range SortedIndices(states) {
		name := string(k)
		if q.id == "layer3.c4000" {
			name = descriptions[k]
		}
		labels = append(labels, name+": "+extremeOK(states[k]))
	}
	return strings.Join(labels, ", ")
}

// A partial walk must never produce an all-clear result. Failure lists use
// numeric index order so that equal observations have a stable representation.
func (q *environmentQuery) fanFailures(count int, failures []string) string {
	if len(failures) > 0 {
		return strings.Join(failures, ", ")
	}
	if count == 0 || len(q.issues) > 0 {
		return ""
	}
	return fmt.Sprintf("%d fans OK", count)
}

func (q *environmentQuery) cienaFans(ctx context.Context) string {
	status := q.table(ctx, "WWP-LEOS-CHASSIS-MIB::wwpLeosChassisFanModuleStatus")
	if len(status) == 0 {
		return ""
	}
	var failures []string
	for _, k := range SortedIndices(status) {
		if status[k] == "ok" {
			continue
		}
		kind := q.table(ctx, "WWP-LEOS-CHASSIS-MIB::wwpLeosChassisFanModuleType")[k]
		name := q.table(ctx, "WWP-LEOS-CHASSIS-MIB::wwpLeosChassisFanModuleNum")[k]
		failures = append(failures, kind+" fan "+name+" failed.")
	}
	return q.fanFailures(len(status), failures)
}

func (q *environmentQuery) dellFans(ctx context.Context) string {
	const description = "RADLAN-HWENVIROMENT::rlEnvMonFanStatusDescr"
	if q.load(ctx, environmentSource{symbol: description}).empty() {
		return q.os10Fans(ctx)
	}
	labels := q.table(ctx, description)
	if len(labels) == 0 {
		return ""
	}
	states := q.table(ctx, "RADLAN-HWENVIROMENT::rlEnvMonFanState")
	var failures []string
	for _, k := range SortedIndices(labels) {
		if states[k] == "" {
			return ""
		}
		if states[k] != "normal" {
			failures = append(failures, labels[k]+": "+states[k])
		}
	}
	return q.fanFailures(len(labels), failures)
}

func (q *environmentQuery) os10Fans(ctx context.Context) string {
	labels := q.table(ctx, "DELLEMC-OS10-CHASSIS-MIB::os10FanEntity")
	if len(labels) == 0 {
		return ""
	}
	slots := q.table(ctx, "DELLEMC-OS10-CHASSIS-MIB::os10FanEntitySlot")
	states := q.table(ctx, "DELLEMC-OS10-CHASSIS-MIB::os10FanOperStatus")
	var failures []string
	for _, k := range SortedIndices(labels) {
		if states[k] == "" {
			return ""
		}
		if states[k] != "up" {
			failures = append(failures, labels[k]+"_"+slots[k]+": "+states[k])
		}
	}
	// The old OS10 method appends the count unconditionally, including
	// failed fans. The native summary lists failures alone in that case.
	return q.fanFailures(len(labels), failures)
}

func (q *environmentQuery) huaweiFans(ctx context.Context) string {
	states := q.table(ctx, "HUAWEI-ENTITY-EXTENT-MIB::hwEntityFanState")
	var failures []string
	for _, k := range SortedIndices(states) {
		if states[k] == "normal" {
			continue
		}
		name := q.table(ctx, "HUAWEI-ENTITY-EXTENT-MIB::hwEntityFanDesc")[k]
		if !envTruthy(name) {
			slot, num, _ := strings.Cut(string(k), ".")
			name = "Slot " + slot + ",Fan " + num
		}
		failures = append(failures, name+": "+states[k])
	}
	return q.fanFailures(len(states), failures)
}

func (q *environmentQuery) timetraFans(ctx context.Context) string {
	states := q.table(ctx, "TIMETRA-CHASSIS-MIB::tmnxChassisFanOperStatus")
	var failures []string
	for _, k := range SortedIndices(states) {
		state := timetraState(states[k])
		if state == "Ok" {
			continue
		}
		chassis, fan, _ := strings.Cut(string(k), ".")
		failures = append(failures, "Fan "+fan+", Chassis "+chassis+": "+state)
	}
	return q.fanFailures(len(states), failures)
}

func (q *environmentQuery) hpSensor(ctx context.Context, n int) string {
	ids := q.table(ctx, "HP-ICF-CHASSIS::hpicfSensorObjectId")
	names := q.table(ctx, "HP-ICF-CHASSIS::hpicfSensorDescr")
	states := q.table(ctx, "HP-ICF-CHASSIS::hpicfSensorStatus")
	category := "fan"
	patterns := []string{""}
	if n > 0 {
		category = "power"
		patterns = []string{"power supply " + strconv.Itoa(n), [2]string{"power supply sensor", "redundant"}[n-1]}
	}
	for _, prefix := range patterns {
		var match string
		for _, k := range SortedIndices(ids) {
			if !strings.Contains(strings.ToLower(ids[k]), category) || !strings.HasPrefix(strings.ToLower(names[k]), prefix) {
				continue
			}
			if match != "" && match != states[k] {
				return q.uncertain("multiple HP sensors report different states")
			}
			match = states[k]
		}
		if envTruthy(match) {
			return match
		}
	}
	return ""
}

const (
	routerGaugeName  Symbol = "MIKROTIK-MIB::mtxrGaugeName"
	routerGaugeValue Symbol = "MIKROTIK-MIB::mtxrGaugeValue"
)

func (q *environmentQuery) routerState(ctx context.Context, name string) string {
	names := q.table(ctx, routerGaugeName)
	values := q.table(ctx, routerGaugeValue)
	for _, k := range SortedIndices(names) {
		if names[k] != name || values[k] == "" {
			continue
		}
		states := [...]string{"ok", "fail", "not-present", "idle", "no-input"}
		n, err := strconv.Atoi(values[k])
		if err != nil || n < 0 || n >= len(states) {
			return "unknown (" + values[k] + ")"
		}
		return states[n]
	}
	return ""
}

func (q *environmentQuery) routerPower(ctx context.Context, n int) string {
	sources := [2]Symbol{"MIKROTIK-MIB::mtxrHlPowerSupplyState", "MIKROTIK-MIB::mtxrHlBackupPowerSupplyState"}
	switch q.scalar(ctx, sources[n-1]) {
	case "":
		return q.routerState(ctx, fmt.Sprintf("psu%d-state", n))
	case "1", "true":
		return "ok"
	default:
		return "fail"
	}
}

var routerFanSpeed = regexp.MustCompile(`^fan[0-9]+-speed$`)

func (q *environmentQuery) routerFans(ctx context.Context) string {
	var parts []string
	if state := q.routerState(ctx, "fan-state"); state != "" {
		parts = append(parts, state)
	}
	speeds := make(map[string]string)
	for i, sym := range []Symbol{"MIKROTIK-MIB::mtxrHlFanSpeed1", "MIKROTIK-MIB::mtxrHlFanSpeed2"} {
		if v := q.scalar(ctx, sym); v != "" {
			speeds[fmt.Sprintf("fan%d", i+1)] = v
		}
	}
	if len(speeds) == 0 {
		values := q.table(ctx, routerGaugeValue)
		for k, name := range q.table(ctx, routerGaugeName) {
			if routerFanSpeed.MatchString(name) && values[k] != "" {
				speeds[strings.TrimSuffix(name, "-speed")] = values[k]
			}
		}
	}
	for _, name := range slices.Sorted(maps.Keys(speeds)) {
		parts = append(parts, name+" "+speeds[name]+" rpm")
	}
	return strings.Join(parts, ", ")
}
