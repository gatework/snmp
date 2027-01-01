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
	ErrTransport = errors.New("protocol: request failed")
	// ErrRequestTimeout marks a timed-out exchange, independent of a caller deadline.
	ErrRequestTimeout = fmt.Errorf("%w: request timed out", ErrTransport)
	// ErrProtocolRejected marks a negative response or a terminal engine report.
	ErrProtocolRejected = errors.New("protocol: request rejected")
	errSession          = fmt.Errorf("%w: session failure", ErrTransport)
)

var _ model.Reader = (*Reader)(nil)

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
		if !echoesName(p, o) {
			return zero, model.ErrMalformed
		}
		return zero, model.ErrMissing
	}
	if p.Error != gosnmp.NoError {
		return zero, fmt.Errorf("GET: %w: %v", ErrProtocolRejected, p.Error)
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
		if r.v1 {
			return zero, model.ErrMalformed
		}
		return vb.Value, model.ErrMissing
	}
	return vb.Value, nil
}

// RFC 1157 specifies the original request bindings and a one-based
// error index. A v1 noSuchName is conclusive only for this exact request.
func echoesName(p *gosnmp.SnmpPacket, requested model.OID) bool {
	if len(p.Variables) != 1 || p.ErrorIndex != 1 || p.Variables[0].Type != gosnmp.Null {
		return false
	}
	name, err := model.ParseOID(p.Variables[0].Name)
	return err == nil && name == requested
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

// CanRetryBulk permits one fresh GETNEXT traversal only for a recoverable
// bulk failure. An explicit refusal must not be masked by a later success.
func CanRetryBulk(err error) bool {
	_, next := errors.AsType[NextError](err)
	if next || errors.Is(err, ErrProtocolRejected) || errors.Is(err, errSession) {
		return false
	}
	return model.Only(err, ErrTransport) || model.Only(err, model.ErrIncomplete)
}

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
	w := walkState{root: root, cursor: root, limit: r.limit, v1: r.v1}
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
			if p.ErrorIndex != 0 || len(p.Variables) != 0 {
				return st, model.ErrMalformed
			}
			n /= 2
			if n < 5 {
				n = 0
			}
			continue
		}
		status, err := w.page(ctx, p, n, yield)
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
	v1           bool
}

func (w *walkState) page(ctx context.Context, p *gosnmp.SnmpPacket, repeats uint32, yield func(model.Index, model.Value) error) (model.Completion, error) {
	if p.Error == gosnmp.NoSuchName && w.v1 {
		if !echoesName(p, w.cursor) {
			return model.Partial, model.ErrMalformed
		}
		return model.Complete, nil
	}
	if p.Error != gosnmp.NoError {
		return model.Partial, fmt.Errorf("walk: %w: %v", ErrProtocolRejected, p.Error)
	}
	// One requested root produces exactly one successor with GETNEXT.
	// GETBULK may return fewer than the requested number of repetitions.
	if p.ErrorIndex != 0 || len(p.Variables) > int(max(repeats, 1)) {
		return model.Partial, model.ErrMalformed
	}
	if repeats == 0 && len(p.Variables) == 0 {
		return model.Partial, errors.Join(model.ErrMalformed, model.ErrIncomplete)
	}
	return w.consume(ctx, p.Variables, yield)
}

func (w *walkState) consume(ctx context.Context, rows []gosnmp.SnmpPDU, yield func(model.Index, model.Value) error) (model.Completion, error) {
	if len(rows) == 0 {
		return model.Partial, model.ErrIncomplete
	}
	status := model.Partial
	for i, v := range rows {
		if err := ctx.Err(); err != nil {
			return model.Partial, err
		}
		if v.Type == gosnmp.EndOfMibView || v.Type == gosnmp.NoSuchObject || v.Type == gosnmp.NoSuchInstance {
			return w.terminal(rows[i:])
		}
		oid, err := model.ParseOID(v.Name)
		if err != nil {
			return model.Partial, fmt.Errorf("protocol: %w: %w", model.ErrMalformed, err)
		}
		if model.CompareArcs(string(oid), string(w.cursor)) <= 0 {
			if status == model.Complete {
				return model.Partial, model.ErrMalformed
			}
			return model.Partial, fmt.Errorf("protocol: non-increasing OID: %w", model.ErrIncomplete)
		}
		suffix, under := strings.CutPrefix(string(oid), string(w.root)+".")
		if !under {
			// A single repeater can pass the requested column mid-page.
			// Validate the remaining successors and end markers without
			// decoding or charging unrelated rows to the column.
			status = model.Complete
			w.cursor = oid
			continue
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
	return status, nil
}

func (w *walkState) terminal(tail []gosnmp.SnmpPDU) (model.Completion, error) {
	if w.v1 {
		return model.Partial, model.ErrMalformed
	}
	// RFC 3416 allows repeated end markers for a single repeater. Each
	// names the last successor, or the request cursor if there was none.
	for _, v := range tail {
		name, err := model.ParseOID(v.Name)
		if err != nil || name != w.cursor {
			return model.Partial, model.ErrMalformed
		}
		// Keep the single noSuchObject convention for a matching root.
		// Never extend it to mixed replies or a partially read column.
		if w.cursor == w.root && len(tail) == 1 && v.Type == gosnmp.NoSuchObject {
			return model.Unsupported, model.ErrNoSuchObject
		}
		if v.Type != gosnmp.EndOfMibView {
			return model.Partial, model.ErrMalformed
		}
	}
	return model.Complete, nil
}
