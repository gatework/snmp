package driver

import (
	"context"
	"errors"
	"testing"

	"github.com/gatework/snmp/internal/query"
)

// A Reader may emit useful rows before discovering that its walk failed.
type projectionSource struct {
	Reader
	rows  bool
	issue error
	first OID
	count int
}

func (s *projectionSource) Walk(_ context.Context, column OID, emit func(Index, Value) error) (Observation, error) {
	s.count++
	if column != s.first || s.rows {
		if err := emit("1", capUint(7)); err != nil {
			return Observation{Completion: Partial}, err
		}
	}
	if column == s.first {
		return Observation{Completion: Unsupported}, s.issue
	}
	return Observation{Completion: Complete}, nil
}

func TestProjectionFallback(t *testing.T) {
	t.Parallel()
	root, err := standard.Resolve(ifDescr)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name  string
		rows  bool
		issue error
	}{
		{"unsupported", false, nil},
		{"only unsupported", false, errors.Join(ErrUnsupported, ErrUnsupported)},
		{"rows", true, ErrUnsupported},
		{"budget", false, errors.Join(ErrUnsupported, ErrBudgetExceeded)},
		{"transport", false, ErrTransport},
		{"offline", true, errors.Join(ErrUnsupported, ErrOfflineMiss)},
		{"cancel", false, errors.Join(ErrUnsupported, context.Canceled)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			src := &projectionSource{first: root, rows: tc.rows, issue: tc.issue}
			p := project(t.Context(), src, ifDescr, ifName)
			got, err := p.finish(p.keys())
			if tc.name == "unsupported" || tc.name == "only unsupported" {
				if err != nil || got.Completion != Complete || len(got.Data) != 1 || p.primary != ifName || src.count != 2 {
					t.Fatal(got, err, src.count)
				}
				return
			}
			if src.count != 1 || p.primary != ifDescr || (len(got.Data) > 0) != tc.rows || got.Completion != Partial || !errors.Is(err, ErrIncomplete) || !errors.Is(err, tc.issue) {
				t.Fatal(got, err, src.count)
			}
			p = project(t.Context(), src, ifName)
			p.load(t.Context(), ifDescr)
			if opt, e := p.finish(p.keys()); opt.Completion != Partial || !errors.Is(e, tc.issue) || !errors.Is(e, ErrIncomplete) {
				t.Fatal(opt, e)
			}
		})
	}
}

type interruptedPrimary struct {
	Reader
	status Completion
	cancel context.CancelFunc
	walks  int
}

func (r *interruptedPrimary) Walk(context.Context, OID, func(Index, Value) error) (Observation, error) {
	r.walks++
	if r.cancel != nil {
		r.cancel()
	}
	return Observation{Completion: r.status}, nil
}

func TestProjectionRequiresConclusivePrimary(t *testing.T) {
	t.Parallel()
	for _, status := range []Completion{Unverified, Partial, Complete, Unsupported} {
		ctx, cancel := context.WithCancel(t.Context())
		reader := &interruptedPrimary{status: status}
		if status == Complete || status == Unsupported {
			reader.cancel = cancel
		}
		var steps []MethodAttempt
		ctx = query.WithObserver(ctx, MethodReader{attempts: &steps})
		p := project(ctx, reader, ifDescr, ifName)
		out, err := p.finish(p.keys())
		cancel()
		if !errors.Is(err, ErrIncomplete) || reader.cancel != nil && !errors.Is(err, context.Canceled) ||
			reader.walks != 1 || p.primary != ifDescr || out.Completion == Complete || len(steps) != 1 || steps[0].Fallback != "" {
			t.Fatal(status, out, err, reader.walks, steps)
		}
	}
}
