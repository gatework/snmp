package driver

import (
	"context"

	"github.com/gatework/snmp/internal/protocol"
	"github.com/gatework/snmp/internal/query"
)

// MethodAttempt is one source or algorithm evaluation, including failed
// candidates and index joins. Rows counts source rows, not network packets.
type MethodAttempt struct {
	Symbol         Symbol
	Algorithm      string
	Exact, Prefix  Index
	Completion     Completion
	Rows           int
	Fallback       string // "empty" or "unsupported" when the next candidate ran.
	NoSuchInstance bool   // Explicit protocol exception on an exact read.
	Err            error
}

// MethodReader records a single synchronous evaluation. It is never cached
// on the device, so separate calls can safely share an immutable view.
type MethodReader struct {
	client   *Client
	attempts *[]MethodAttempt
}

// MethodReader attaches an optional per-call record of actual evaluations.
func (c *Client) MethodReader(attempts *[]MethodAttempt) MethodReader {
	return MethodReader{client: c, attempts: attempts}
}

// ReadLeaf reads a native object without authorizing any additional sources.
func (r MethodReader) ReadLeaf(ctx context.Context, s Symbol, sel query.Selection) (Sample[map[Index]Field[Value]], error) {
	return r.observe(ctx, s, sel, true)
}

func (r MethodReader) record(a MethodAttempt) {
	if r.attempts != nil {
		*r.attempts = append(*r.attempts, a)
	}
}

func (r MethodReader) fallback(reason string) {
	if r.attempts != nil && len(*r.attempts) > 0 {
		steps := *r.attempts
		steps[len(steps)-1].Fallback = reason
	}
}

func (r MethodReader) source(ctx context.Context, s Symbol, sel query.Selection) (Sample[map[Index]Field[Value]], error) {
	return r.observe(ctx, s, sel, false)
}

func (r MethodReader) observe(ctx context.Context, s Symbol, sel query.Selection, direct bool) (Sample[map[Index]Field[Value]], error) {
	col, err := r.leaf(ctx, s, sel, direct)
	if r.attempts != nil {
		r.record(MethodAttempt{Symbol: s, Exact: sel.Exact, Prefix: sel.Prefix, Completion: col.Completion,
			Rows: len(col.Data), Err: err, NoSuchInstance: protocol.NoSuchInstance(col.Data[sel.Exact].Value)})
	}
	return col, err
}
