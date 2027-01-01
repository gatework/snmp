package snmp

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"iter"
	"net"
	"slices"
	"strconv"
	"strings"
	"time"
)

// ResultPage is the v1 projection for authorized CLI and tool consumers.
// Coverage and truncation are independent. A nonempty Next requests another
// page of this exact snapshot. It never grants permission to read a device.
type ResultPage struct {
	Version    int         `json:"version"`
	Operation  string      `json:"operation"`
	Device     string      `json:"device"`
	Snapshot   string      `json:"snapshot"`
	ObservedAt time.Time   `json:"observed_at"`
	Scope      ScopeKind   `json:"scope,omitempty"`
	ScopeName  string      `json:"scope_name,omitempty"`
	Completion string      `json:"completion"`
	Rows       []ResultRow `json:"rows"`
	Issues     []string    `json:"issues"`
	Next       string      `json:"next,omitempty"`
}

// ResultRow contains only allowlisted observations. Raw configuration,
// authorization session identifiers and transport error strings are excluded.
type ResultRow struct {
	Kind     string           `json:"kind"`
	Name     string           `json:"name,omitempty"`
	IfIndex  IfIndex          `json:"if_index,omitempty"`
	MAC      string           `json:"mac,omitempty"`
	IP       string           `json:"ip,omitempty"`
	Zone     *uint32          `json:"zone,omitempty"`
	Source   Symbol           `json:"source,omitempty"`
	Index    Index            `json:"index,omitempty"`
	VLANs    []VLANIndex      `json:"vlans,omitempty"`
	State    string           `json:"state,omitempty"`
	Evidence []LocationReason `json:"evidence,omitempty"`
	Barriers []LocationReason `json:"barriers,omitempty"`
	Summary  string           `json:"summary"`
}

func (r ResultRow) clone() ResultRow {
	if r.Zone != nil {
		r.Zone = new(*r.Zone)
	}
	r.VLANs = slices.Clone(r.VLANs)
	r.Evidence = slices.Clone(r.Evidence)
	r.Barriers = slices.Clone(r.Barriers)
	return r
}

// PageRequest selects a bounded page from an already authorized observation.
// Device must match the observed asset when WithDeviceID was supplied.
// Snapshot is an opaque host-assigned identifier unique to the authorization
// scope and immutable observation. It must change on refresh or reauthorization.
type PageRequest struct {
	Device, Snapshot string
	Cursor           string
	Limit            int
}

// Report is a lazy projection. Reopening a page only accesses immutable data.
type Report struct {
	snapshot          *CollectionSnapshot
	operation, filter string
	rows              iter.Seq[ResultRow]
	seek              func(int) iter.Seq[ResultRow]
	status            Completion
	detail            func(int, ResultRow) ResultRowV2
	withBindings      bool
}

// ErrPage identifies an invalid cursor, page size or snapshot identity.
var ErrPage = errors.New("snmp: invalid page request")

// Page emits at most 100 rows and 64 KiB of compact JSON including metadata.
// Oversize rows are reported and consumed so that pagination always advances.
// Counter diagnostics require PageV2.
func (r Report) Page(q PageRequest) (ResultPage, error) {
	if r.operation == "port.counters" || r.operation == "port.rates" {
		return ResultPage{}, ErrPage
	}
	head, rows, err := renderPage(r, q, 1, func(_ int, row ResultRow) ResultRow { return row })
	head.Rows = rows
	return head, err
}

// Count encoded bytes on the requested representation. Appending source evidence
// to an already paged response could exceed the byte budget or skip records.
func renderPage[R ResultRow | ResultRowV2](r Report, q PageRequest, version int, project func(int, ResultRow) R) (ResultPage, []R, error) {
	if q.Limit == 0 {
		q.Limit = 25
	}
	if r.snapshot == nil || r.snapshot.device != "" && r.snapshot.device != q.Device {
		return ResultPage{}, nil, ErrPage
	}
	if q.Limit < 1 || q.Limit > 100 || !validName(q.Device) || !validName(q.Snapshot) || r.rows == nil && r.seek == nil {
		return ResultPage{}, nil, ErrPage
	}
	p := r.header(q)
	p.Version = version
	rows := []R{}
	token, start, err := r.cursor(p, q, version)
	if err != nil {
		return ResultPage{}, nil, err
	}
	head, err := json.Marshal(p)
	// Reserve room for the continuation and a single oversize warning.
	room := (64 << 10) - len(head) - 160
	if err != nil || room <= 0 {
		return ResultPage{}, nil, ErrPage
	}
	pos := 0
	skipped := false
	seq := r.rows
	if r.seek != nil {
		seq = r.seek(start)
		pos = start
	}
	for row := range seq {
		if pos < start {
			pos++
			continue
		}
		if pos-start >= q.Limit {
			p.Next = token + strconv.Itoa(pos)
			break
		}
		item := project(pos, row)
		b, err := json.Marshal(item)
		if err != nil {
			return ResultPage{}, nil, ErrPage
		}
		if len(b)+1 > room {
			if len(rows) > 0 {
				p.Next = token + strconv.Itoa(pos)
				break
			}
			skipped = true
			pos++
			continue
		}
		rows = append(rows, item)
		room -= len(b) + 1
		pos++
	}
	if start > 0 && pos <= start {
		return ResultPage{}, nil, ErrPage
	}
	if skipped {
		p.Completion = "partial"
		p.Issues = append(p.Issues, "row_too_large")
	}
	return p, rows, nil
}

func (r Report) cursor(p ResultPage, q PageRequest, version int) (string, int, error) {
	fields := []string{q.Device, q.Snapshot, string(p.Scope), p.ScopeName, r.operation, r.filter}
	// A logical scope can be remapped to another protocol context. Keep the
	// context out of the payload but bind it to the continuation.
	if r.snapshot.protocol != "" {
		fields = append(fields, r.snapshot.protocol)
	}
	identity, _ := json.Marshal(fields)
	if version != 1 {
		identity = append(identity, byte(version))
	}
	token := fmt.Sprintf("%x.", sha256.Sum256(identity))
	start := 0
	if q.Cursor != "" {
		raw, ok := strings.CutPrefix(q.Cursor, token)
		n, err := strconv.Atoi(raw)
		if !ok || err != nil || n < 1 || strconv.Itoa(n) != raw {
			return "", 0, ErrPage
		}
		start = n
	}
	return token, start, nil
}

func (r Report) header(q PageRequest) ResultPage {
	s := r.snapshot
	p := ResultPage{Version: 1, Operation: r.operation, Device: q.Device, Snapshot: q.Snapshot, Completion: completionName(r.status),
		ObservedAt: s.observed, Scope: s.scope.Kind, ScopeName: s.scope.Name, Rows: []ResultRow{}, Issues: []string{}}
	if strings.HasPrefix(r.operation, "method.") && r.status != Complete {
		p.Issues = append(p.Issues, "method_"+p.Completion)
	}
	// Summary categories are bounded independently of the number of
	// selectors. CollectionReport retains one pageable row per request.
	for _, c := range s.coverage {
		if (c.Err == nil && c.Completion != Partial) || !r.uses(c.Domain) {
			continue
		}
		domain := c.Domain
		if c.Query.Name != "" {
			domain = "method"
		}
		code := domain + "_" + completionName(c.Completion)
		if slices.Contains(p.Issues, code) {
			continue
		}
		if len(p.Issues) == 32 {
			p.Issues = append(p.Issues, "more_issues")
			break
		}
		p.Issues = append(p.Issues, code)
	}
	return p
}

func completionName(c Completion) string {
	switch c {
	case Complete:
		return "complete"
	case Partial:
		return "partial"
	case Unsupported:
		return "unsupported"
	case Unverified:
		return "unverified"
	}
	return "unverified"
}

func macText(mac [6]byte) string { return net.HardwareAddr(mac[:]).String() }

func forwardingResult(f ForwardingEntry) ResultRow {
	row := ResultRow{Kind: "forwarding", Source: f.Source, Index: f.Index, MAC: macText(f.Key.MAC), VLANs: f.VLANs.Values(), State: "unknown"}
	if f.Interface.State == Present {
		row.IfIndex = f.Interface.Value
	}
	if f.Status.State == Present {
		switch f.Status.Value {
		case FDBLearned:
			row.State = "learned"
		case FDBSelf:
			row.State = "self"
		case FDBManagement:
			row.State = "management"
		case FDBInvalid:
			row.State = "invalid"
		case FDBOther:
			row.State = "other"
		}
	}
	row.Summary = row.State
	return row
}

// MACReport lists all forwarding sources, including unresolved records.
func (s *CollectionSnapshot) MACReport() Report {
	return Report{snapshot: s, operation: "mac.list", status: s.learning.Completion(), seek: pageRows(s.learning.rows.Data, forwardingResult)}
}

// BindingReport keeps zone zero distinct from addresses without a zone.
func (s *CollectionSnapshot) BindingReport() Report {
	return Report{snapshot: s, operation: "binding.list", status: s.bindings.Completion(), seek: pageRows(s.bindings.rows.Data, bindingResult)}
}

// Seek to the original row offset before projection. A later page must never
// expand the VLAN lists or hardware addresses of all preceding records.
func pageRows[T any](rows []T, project func(T) ResultRow) func(int) iter.Seq[ResultRow] {
	return func(start int) iter.Seq[ResultRow] {
		return func(yield func(ResultRow) bool) {
			for _, v := range rows[min(start, len(rows)):] {
				if !yield(project(v)) {
					return
				}
			}
		}
	}
}

func bindingResult(b NeighborBinding) ResultRow {
	row := ResultRow{Kind: "binding", IP: b.Address.String(), IfIndex: b.Interface, Source: b.Source, Index: b.Key, State: "unresolved"}
	if b.AddressType == 3 || b.AddressType == 4 {
		row.Zone = &b.Zone
	}
	if b.PhysicalAddress.State == Present && len(b.PhysicalAddress.Value) == 6 {
		row.MAC = macText([6]byte(b.PhysicalAddress.Value))
		if b.Usable() {
			row.State = "resolved"
		}
	}
	row.Summary = row.State
	return row
}
