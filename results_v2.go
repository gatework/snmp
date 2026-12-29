package snmp

import (
	"slices"
	"time"
)

// ResultPageV2 includes row-level evidence. Its cursors are independent of v1.
type ResultPageV2 struct {
	Version    int           `json:"version"`
	Operation  string        `json:"operation"`
	Device     string        `json:"device"`
	Snapshot   string        `json:"snapshot"`
	ObservedAt time.Time     `json:"observed_at"`
	Scope      ScopeKind     `json:"scope,omitempty"`
	ScopeName  string        `json:"scope_name,omitempty"`
	Completion string        `json:"completion"`
	Rows       []ResultRowV2 `json:"rows"`
	Issues     []string      `json:"issues"`
	Next       string        `json:"next,omitempty"`
}

// ResultRowV2 preserves the business index separately from its original
// source. An absent trust verdict means the operation did not evaluate trust.
type ResultRowV2 struct {
	ResultRow

	LLDPv2Agent    *uint32          `json:"lldpv2_agent,omitempty"`
	NearestBridge  *bool            `json:"nearest_bridge,omitempty"`
	Exact          Index            `json:"exact,omitempty"`
	Prefix         Index            `json:"prefix,omitempty"`
	Inputs         []ResultInput    `json:"inputs,omitempty"`
	SourceIndex    Index            `json:"source_index,omitempty"`
	Derived        bool             `json:"derived,omitempty"`
	Trust          string           `json:"trust,omitempty"`
	Status         DeviceStatus     `json:"status,omitempty"`
	Completion     string           `json:"completion,omitempty"`
	Stage          MethodStage      `json:"stage,omitempty"`
	Issue          string           `json:"issue,omitempty"`
	CatalogVersion string           `json:"catalog_version,omitempty"`
	RulesVersion   string           `json:"rules_version,omitempty"`
	Attempts       []ResultAttempt  `json:"attempts,omitempty"`
	Counter        *CounterEvidence `json:"counter,omitempty"`
}

// ResultInput identifies an original cell used in a composite projection.
// Its raw contents are deliberately omitted.
type ResultInput struct {
	Symbol Symbol `json:"symbol"`
	Index  Index  `json:"index,omitempty"`
	State  string `json:"state"`
}

// ResultAttempt is an allowlisted projection, without raw transport errors.
type ResultAttempt struct {
	Symbol         Symbol `json:"symbol,omitempty"`
	Algorithm      string `json:"algorithm,omitempty"`
	Exact          Index  `json:"exact,omitempty"`
	Prefix         Index  `json:"prefix,omitempty"`
	Completion     string `json:"completion"`
	Rows           int    `json:"rows"`
	Fallback       string `json:"fallback,omitempty"`
	NoSuchInstance bool   `json:"no_such_instance,omitempty"`
	Issue          string `json:"issue,omitempty"`
}

// CounterGuard exposes a window's time evidence without disclosing ifName.
// Tick strings are decimal hundredths of a second. An absent tick is unknown.
type CounterGuard struct {
	Identity           string `json:"identity"`
	Completion         string `json:"completion"`
	StartUptime        string `json:"start_uptime,omitempty"`
	EndUptime          string `json:"end_uptime,omitempty"`
	StartDiscontinuity string `json:"start_discontinuity,omitempty"`
	EndDiscontinuity   string `json:"end_discontinuity,omitempty"`
}

// CounterEvidence records the inputs behind one displayed reading or rate.
// Decimal strings retain every counter bit. A missing value is distinct from zero.
type CounterEvidence struct {
	Guard              CounterGuard `json:"guard,omitzero"`
	PreviousGuard      CounterGuard `json:"previous_guard,omitzero"`
	IdentityMatch      *bool        `json:"identity_match,omitempty"`
	MaxBitsPerSecond   string       `json:"max_bits_per_second,omitempty"`
	MaxEventsPerSecond string       `json:"max_events_per_second,omitempty"`
	MinIntervalSeconds float64      `json:"min_interval_seconds,omitempty"`
	MaxIntervalSeconds float64      `json:"max_interval_seconds,omitempty"`
	State              string       `json:"state,omitempty"`
	Completion         string       `json:"completion,omitempty"`
	PreviousState      string       `json:"previous_state,omitempty"`
	PreviousCompletion string       `json:"previous_completion,omitempty"`
	StartedAt          time.Time    `json:"started_at"`
	EndedAt            time.Time    `json:"ended_at"`
	Width              uint8        `json:"width,omitempty"`
	Value              string       `json:"value,omitempty"`
	PreviousStart      time.Time    `json:"previous_start,omitzero"`
	PreviousEnd        time.Time    `json:"previous_end,omitzero"`
	PreviousWidth      uint8        `json:"previous_width,omitempty"`
	PreviousValue      string       `json:"previous_value,omitempty"`
	PreviousSource     Symbol       `json:"previous_source,omitempty"`
	Delta              string       `json:"delta,omitempty"`
	IntervalSeconds    float64      `json:"interval_seconds,omitempty"`
	PerSecond          *float64     `json:"per_second,omitempty"`
	BitsPerSecond      *float64     `json:"bits_per_second,omitempty"`
	Reason             string       `json:"reason,omitempty"`
}

func (r ResultRowV2) clone() ResultRowV2 {
	r.ResultRow = r.ResultRow.clone()
	r.Attempts = slices.Clone(r.Attempts)
	r.Inputs = slices.Clone(r.Inputs)
	if r.LLDPv2Agent != nil {
		r.LLDPv2Agent = new(*r.LLDPv2Agent)
	}
	if r.NearestBridge != nil {
		r.NearestBridge = new(*r.NearestBridge)
	}
	if r.Counter != nil {
		v := *r.Counter
		if v.IdentityMatch != nil {
			v.IdentityMatch = new(*v.IdentityMatch)
		}
		if v.PerSecond != nil {
			v.PerSecond = new(*v.PerSecond)
		}
		if v.BitsPerSecond != nil {
			v.BitsPerSecond = new(*v.BitsPerSecond)
		}
		r.Counter = &v
	}
	return r
}

// EvidenceReport freezes a projection authorized by the host. Use PageV2
// to retain evidence. The host binds its authorization revision into Snapshot.
func EvidenceReport(operation, filter string, at time.Time, status Completion, rows []ResultRowV2) Report {
	frozen := make([]ResultRowV2, len(rows))
	for i, row := range rows {
		frozen[i] = row.clone()
	}
	return frozenReport(operation, filter, at, status, frozen)
}

func frozenReport(operation, filter string, at time.Time, status Completion, frozen []ResultRowV2) Report {
	return Report{snapshot: &CollectionSnapshot{observed: at}, operation: operation, filter: filter, status: status,
		seek:   pageRows(frozen, func(r ResultRowV2) ResultRow { return r.ResultRow.clone() }),
		detail: func(i int, _ ResultRow) ResultRowV2 { return frozen[i].clone() },
	}
}

// PageV2 applies the same byte and row limits as Page after including evidence.
func (r Report) PageV2(q PageRequest) (ResultPageV2, error) {
	h, rows, err := renderPage(r, q, 2, r.projection())
	if err != nil {
		return ResultPageV2{}, err
	}
	return ResultPageV2{
		Version: h.Version, Operation: h.Operation, Device: h.Device, Snapshot: h.Snapshot, ObservedAt: h.ObservedAt,
		Scope: h.Scope, ScopeName: h.ScopeName, Completion: h.Completion, Rows: rows, Issues: h.Issues, Next: h.Next,
	}, nil
}

// Build the source lookup only for a page that actually emits a neighbor.
// Keep it local so concurrent readers never mutate the report.
func (r Report) projection() func(int, ResultRow) ResultRowV2 {
	if r.detail != nil {
		return r.detail
	}
	type peerKey struct {
		symbol Symbol
		index  Index
	}
	var peers map[peerKey]int
	return func(i int, row ResultRow) ResultRowV2 {
		v := r.evidenceRow(i, row)
		if row.Kind != "neighbor" {
			return v
		}
		neighbors := r.snapshot.ports.neighbors.rows.Data
		if peers == nil {
			peers = make(map[peerKey]int)
			for j, peer := range neighbors {
				if peer.Remote.V2 {
					peers[peerKey{peer.Source, peer.Key}] = j
				}
			}
		}
		if j, ok := peers[peerKey{row.Source, row.Index}]; ok {
			peer := neighbors[j]
			v.LLDPv2Agent = new(peer.Remote.Agent)
			if peer.NearestBridge.State == Present {
				v.NearestBridge = new(peer.NearestBridge.Value)
			}
		}
		return v
	}
}

func (r Report) evidenceRow(i int, row ResultRow) ResultRowV2 {
	v := ResultRowV2{ResultRow: row}
	if row.Source != "" {
		v.SourceIndex = row.Index
	}
	if row.Kind == "location" || row.Kind == "candidate" {
		if barrier := r.snapshot.endpoints.evidence.SourceBarrier; barrier != "" {
			if !slices.Contains(v.Barriers, barrier) {
				v.Barriers = append(v.Barriers, barrier)
			}
			v.Trust = "untrusted"
		} else if slices.Contains(row.Barriers, ReasonUntrustedSource) || slices.Contains(row.Barriers, ReasonIdentityConflict) {
			v.Trust = "untrusted"
		} else if row.State == "confirmed" {
			v.Trust = "trusted"
		}
	}
	if row.Kind == "coverage" && i < len(r.snapshot.coverage) {
		c := r.snapshot.coverage[i]
		if c.Err != nil {
			v.Issue = IssueCode(c.Err)
		} else if c.Completion == Partial {
			v.Issue = "incomplete"
		}
	}
	return v
}
