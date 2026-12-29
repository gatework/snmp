package driver

import (
	"context"
	"errors"
	"testing"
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
			got, err := finishProjection(p, p.keys())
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
			if opt, e := finishProjection(p, p.keys()); opt.Completion != Partial || !errors.Is(e, tc.issue) || !errors.Is(e, ErrIncomplete) {
				t.Fatal(opt, e)
			}
		})
	}
}
