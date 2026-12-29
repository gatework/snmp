package ports

import (
	"regexp"
	"strconv"

	"github.com/gatework/snmp/internal/model"
)

// PowerBudget reports one group, slot or chassis budget at its native index.
// A reserved allocation may exceed the measured draw under static allocation.
type PowerBudget struct {
	Key                                    model.Index
	Source                                 model.Symbol
	CapacityMilliwatts, ConsumedMilliwatts model.Field[uint64]
	FreeMilliwatts, ReservedMilliwatts     model.Field[uint64]
	Status, UsageThresholdPercent          model.Field[uint32]
}

// ClassLimit gives a PD-side ceiling only while power is being delivered.
// Measured draw and negotiated power are separate observations.
func ClassLimit(status, class model.Field[uint32]) model.Field[uint32] {
	limits := [...]uint32{12950, 3840, 6490, 12950, 25500}
	if status.State != model.Present || status.Value != 3 || class.State != model.Present || class.Value >= uint32(len(limits)) {
		return model.Field[uint32]{}
	}
	return model.Field[uint32]{State: model.Present, Value: limits[class.Value]}
}

// Detection maps observed vendor states to the POWER-ETHERNET-MIB vocabulary.
// A new or ambiguous label remains unknown and is retained in VendorStatus.
func Detection(status model.Field[string]) model.Field[uint32] {
	if status.State != model.Present {
		return model.Field[uint32]{State: status.State}
	}
	var code uint32
	switch status.Value {
	case "disabled", "offAdmin":
		code = 1
	case "turning-on", "waitingForLoad", "searching", "offDetectionProgress":
		code = 2
	case "on", "poweredOn", "deliveringPower":
		code = 3
	case "overload", "short", "voltage-high", "voltage-low", "hardware-fault", "overtemperature",
		"shortCircuit", "voltageTooLow", "currentTooLow", "voltageTooHigh", "controllerError", "fault", "offHardwareError":
		code = 4
	case "test":
		code = 5
	case "denyLowPriority", "otherFault", "nonstandard-pd", "offPowerManagement", "offIllegalClass", "offNonStandardPd":
		code = 6
	default:
		return model.Field[uint32]{}
	}
	return model.Field[uint32]{State: model.Present, Value: code}
}

var (
	juniperPSE = regexp.MustCompile("^(?:fe|ge|xe|et)-([0-9]+)/0/([0-9]+)$")
	tpPort     = regexp.MustCompile("(?:^|[^0-9/])1/0/([0-9]+)$")
)

// JuniperPSE maps a physical port description to its one-based PSE pair.
// Subinterfaces and other PICs have no verified mapping.
func JuniperPSE(description string) model.Index {
	parts := juniperPSE.FindStringSubmatch(description)
	if parts == nil {
		return ""
	}
	slot, e := strconv.ParseUint(parts[1], 10, 31)
	port, err := strconv.ParseUint(parts[2], 10, 31)
	if e != nil || err != nil || slot >= 2147483647 || port >= 2147483647 {
		return ""
	}
	return model.Index(strconv.FormatUint(slot+1, 10) + "." + strconv.FormatUint(port+1, 10))
}

// TPLinkPSE recognizes the device-local 1/0/n physical port notation.
func TPLinkPSE(description string) model.Index {
	parts := tpPort.FindStringSubmatch(description)
	if parts == nil {
		return ""
	}
	n, err := strconv.ParseUint(parts[1], 10, 31)
	if err != nil || n == 0 {
		return ""
	}
	return model.Index(strconv.FormatUint(n, 10))
}
