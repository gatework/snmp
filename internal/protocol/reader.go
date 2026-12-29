package protocol

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/gosnmp/gosnmp"

	"github.com/gatework/snmp/internal/model"
)

const (
	defaultBulk     = 20
	defaultRequests = 100000
	defaultBytes    = 64 << 20
)

var (
	// ErrBudgetExceeded indicates that a read would exceed the operation budget.
	ErrBudgetExceeded = errors.New("protocol: operation budget exhausted")
	// ErrTransport classifies transport and session failures without disclosing payloads.
	ErrTransport              = errors.New("protocol: request failed")
	_            model.Reader = (*Reader)(nil)
)

// Limits applies per logical operation, except for Rows, which is per column.
type Limits struct {
	Rows     int
	Requests int
	Bytes    int64
}

// Reader exclusively borrows a connected session. The gate serializes all
// access to session state and wire budget counters. User callbacks run outside it.
type Reader struct {
	session *gosnmp.GoSNMP
	gate    chan struct{}
	request func(context.Context, gosnmp.PDUType, model.OID, uint32) (*gosnmp.SnmpPacket, error)
	limits  Limits
	v1      bool
	bulk    uint32
	limit   int
	writes  bool
}

// Wrap adapts a read-only session with the default request and byte budgets.
func Wrap(session *gosnmp.GoSNMP, maxRows int) (*Reader, error) {
	return New(session, Limits{Rows: maxRows}, false)
}

// New borrows a connected session. Write access is reserved for owned sessions
// configured by the root package, and is withheld from vendor providers.
func New(session *gosnmp.GoSNMP, limits Limits, writes bool) (*Reader, error) {
	if session == nil || session.Conn == nil || session.Timeout <= 0 || limits.Rows < 1 || limits.Requests < 0 || limits.Bytes < 0 {
		return nil, fmt.Errorf("protocol: connected session, timeout and limits required: %w", model.ErrMalformed)
	}
	if session.Version != gosnmp.Version1 && session.Version != gosnmp.Version2c && session.Version != gosnmp.Version3 {
		return nil, model.ErrUnsupported
	}
	if session.Version == gosnmp.Version3 {
		params, ok := session.SecurityParameters.(*gosnmp.UsmSecurityParameters)
		if !ok || params == nil || session.SecurityModel != gosnmp.UserSecurityModel {
			return nil, model.ErrMalformed
		}
	}
	if limits.Requests == 0 {
		limits.Requests = defaultRequests
	}
	if limits.Bytes == 0 {
		limits.Bytes = defaultBytes
	}
	r := &Reader{session: session, gate: make(chan struct{}, 1), limits: limits, limit: limits.Rows,
		v1: session.Version == gosnmp.Version1, bulk: min(session.MaxRepetitions, 255), writes: writes}
	if r.bulk == 0 {
		r.bulk = defaultBulk
	}
	r.request = r.fetch
	return r, nil
}

// Read obtains one exact instance. Explicit missing values are distinct from
// transport failures and malformed responses.
func (r *Reader) Read(ctx context.Context, o model.OID) (model.Value, error) {
	var zero model.Value
	o, err := model.ParseOID(string(o))
	if err != nil {
		return zero, err
	}
	p, err := r.request(r.WithBudget(ctx), gosnmp.GetRequest, o, 0)
	if err != nil {
		return zero, err
	}
	if p == nil || p.PDUType != gosnmp.GetResponse {
		return zero, model.ErrMalformed
	}
	if p.Error == gosnmp.NoSuchName && r.v1 {
		return zero, model.ErrMissing
	}
	if p.Error != gosnmp.NoError {
		return zero, fmt.Errorf("protocol: GET: %v", p.Error)
	}
	if len(p.Variables) != 1 || p.ErrorIndex != 0 {
		return zero, model.ErrMalformed
	}
	vb, err := Convert(p.Variables[0])
	if err != nil {
		return zero, err
	}
	if vb.OID != o {
		return zero, model.ErrMalformed
	}
	if vb.Value.Kind == model.Missing {
		return vb.Value, model.ErrMissing
	}
	return vb.Value, nil
}

// Walk traverses one subtree in numeric OID order. v1 uses GETNEXT.
func (r *Reader) Walk(ctx context.Context, root model.OID, yield func(model.Index, model.Value) error) (model.Observation, error) {
	n := r.bulk
	if r.v1 {
		n = 0
	}
	return r.walk(ctx, root, yield, n)
}

// WalkNext disables bulk reads for subtrees that only support GETNEXT.
func (r *Reader) WalkNext(ctx context.Context, root model.OID, yield func(model.Index, model.Value) error) (model.Observation, error) {
	return r.walk(ctx, root, yield, 0)
}

// NextError identifies an interrupted GETNEXT traversal, even when the
// walk started with GETBULK and switched modes after repeated tooBig replies.
type NextError struct{ Err error }

func (e NextError) Error() string { return e.Err.Error() }
func (e NextError) Unwrap() error { return e.Err }

func (r *Reader) walk(ctx context.Context, root model.OID, yield func(model.Index, model.Value) error, n uint32) (model.Observation, error) {
	st := model.Observation{ObservedAt: time.Now().UTC(), Completion: model.Partial}
	root, err := model.ParseOID(string(root))
	if err != nil {
		return st, err
	}
	if yield == nil {
		return st, model.ErrMalformed
	}
	ctx = r.WithBudget(ctx)
	w := walkState{root: root, cursor: root, limit: r.limit}
	for {
		if err := ctx.Err(); err != nil {
			return st, err
		}
		op := gosnmp.GetNextRequest
		if n > 0 {
			op = gosnmp.GetBulkRequest
		}
		p, err := r.request(ctx, op, w.cursor, n)
		if err != nil {
			return st, walkError(n, err)
		}
		if p == nil || p.PDUType != gosnmp.GetResponse {
			return st, model.ErrMalformed
		}
		if p.Error == gosnmp.TooBig && n > 0 {
			n /= 2
			if n < 5 {
				n = 0
			}
			continue
		}
		if p.Error == gosnmp.NoSuchName && r.v1 {
			st.Completion = model.Complete
			return st, nil
		}
		if p.Error != gosnmp.NoError {
			return st, fmt.Errorf("protocol: walk: %v", p.Error)
		}
		if p.ErrorIndex != 0 {
			return st, model.ErrMalformed
		}
		status, err := w.consume(ctx, p.Variables, yield)
		if err != nil || status != model.Partial {
			st.Completion = status
			return st, walkError(n, err)
		}
	}
}

func walkError(repetitions uint32, err error) error {
	if repetitions == 0 && (errors.Is(err, ErrTransport) || errors.Is(err, model.ErrIncomplete)) {
		return NextError{err}
	}
	return err
}

type walkState struct {
	root, cursor model.OID
	count, limit int
}

func (w *walkState) consume(ctx context.Context, rows []gosnmp.SnmpPDU, yield func(model.Index, model.Value) error) (model.Completion, error) {
	if len(rows) == 0 {
		return model.Partial, model.ErrIncomplete
	}
	for _, v := range rows {
		if err := ctx.Err(); err != nil {
			return model.Partial, err
		}
		if v.Type == gosnmp.EndOfMibView {
			return model.Complete, nil
		}
		if v.Type == gosnmp.NoSuchObject || v.Type == gosnmp.NoSuchInstance {
			if w.count == 0 && v.Type == gosnmp.NoSuchObject {
				return model.Unsupported, model.ErrNoSuchObject
			}
			return model.Partial, model.ErrIncomplete
		}
		oid, err := model.ParseOID(v.Name)
		if err != nil {
			return model.Partial, err
		}
		if model.CompareArcs(string(oid), string(w.cursor)) <= 0 {
			return model.Partial, fmt.Errorf("protocol: non-increasing OID: %w", model.ErrIncomplete)
		}
		suffix, under := strings.CutPrefix(string(oid), string(w.root)+".")
		if !under {
			return model.Complete, nil
		}
		if w.count >= w.limit {
			return model.Partial, fmt.Errorf("protocol: row limit %d: %w: %w", w.limit, model.ErrIncomplete, ErrBudgetExceeded)
		}
		vb, err := convertParsed(oid, v)
		if err != nil {
			return model.Partial, err
		}
		if err := yield(model.Index(suffix), vb.Value); err != nil {
			return model.Partial, err
		}
		w.count++
		w.cursor = oid
	}
	return model.Partial, nil
}
