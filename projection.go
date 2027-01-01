package snmp

import (
	"context"
	"errors"
	"slices"
)

// IssueCode projects an observation error to a stable category. It never
// returns raw reader, callback or transport messages.
func IssueCode(err error) string {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, context.Canceled):
		return "canceled"
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	case errors.Is(err, ErrRequestTimeout):
		return "request_timeout"
	case errors.Is(err, ErrProtocolRejected):
		return "protocol_rejected"
	case errors.Is(err, ErrBudgetExceeded):
		return "budget_exceeded"
	case errors.Is(err, ErrReadRestricted):
		return "restricted"
	case errors.Is(err, ErrCatalogConflict):
		return "ambiguous_definition"
	case errors.Is(err, ErrInvalidOID):
		return "invalid_oid"
	case errors.Is(err, ErrMalformed):
		return "malformed"
	case errors.Is(err, ErrOfflineMiss):
		return "offline_miss"
	case errors.Is(err, ErrTransport):
		return "transport"
	case errors.Is(err, ErrIncomplete):
		return "incomplete"
	case errors.Is(err, ErrNoSuchObject):
		return "no_such_object"
	case errors.Is(err, ErrMissing):
		return "missing"
	case errors.Is(err, ErrUnsupported):
		return "unsupported"
	default:
		return "failed"
	}
}

// Status evaluates just this observation, independent of failed siblings.
func (r MethodResult) Status() DeviceStatus {
	switch {
	case errors.Is(r.Err, context.Canceled):
		return DeviceCanceled
	case r.Conclusive():
		return DeviceComplete
	case len(r.Sample.Data) > 0:
		return DevicePartial
	default:
		return DeviceFailed
	}
}

// Project retains one row per value and a coverage row for an empty result.
// Only project a method and its source metadata for an authorized audience.
// A nil format suppresses all values. A non-nil format receives a detached copy.
func (r MethodResult) Project(format func(Value) string) []ResultRowV2 {
	base := ResultRowV2{
		Kind: "coverage", Name: r.Query.Name, State: "unknown", Exact: r.Query.Exact, Prefix: r.Query.Prefix,
		Status: r.Status(), Completion: completionName(r.Sample.Completion), Stage: r.Stage, Issue: IssueCode(r.Err), CatalogVersion: r.CatalogVersion, RulesVersion: r.RulesVersion,
	}
	for _, a := range r.Attempts {
		base.Attempts = append(base.Attempts, ResultAttempt{
			Symbol: a.Symbol, Algorithm: a.Algorithm, Exact: a.Exact, Prefix: a.Prefix,
			Completion: completionName(a.Completion), Rows: a.Rows, Issue: IssueCode(a.Err),
			Fallback: a.Fallback, NoSuchInstance: a.NoSuchInstance,
		})
	}
	if len(r.Sample.Data) == 0 {
		if r.Conclusive() && r.Sample.Completion == Complete {
			base.State = "empty"
		}
		return []ResultRowV2{base}
	}
	out := make([]ResultRowV2, len(r.Sample.Data))
	for i, cell := range r.Sample.Data {
		row := base
		row.Attempts = slices.Clone(base.Attempts)
		row.Kind, row.Index, row.Source, row.SourceIndex, row.Derived = "value", cell.Index, cell.Symbol, cell.SourceIndex, cell.Derived()
		for _, input := range cell.Inputs {
			row.Inputs = append(row.Inputs, ResultInput{Symbol: input.Symbol, Index: input.Index, State: fieldState(input.Raw.State)})
		}
		row.State = fieldState(cell.Value.State)
		if cell.Value.State == Present && format != nil {
			row.Summary = format(cell.Value.Value.Clone())
		}
		out[i] = row
	}
	return out
}

func fieldState(state State) string {
	switch state {
	case Present:
		return "present"
	case Invalid:
		return "invalid"
	case Absent:
		return "absent"
	case Unknown:
		return "unknown"
	}
	return "unknown"
}
