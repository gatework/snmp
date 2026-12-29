package model

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
)

func TestOnlyMissing(t *testing.T) {
	wrapped := fmt.Errorf("lookup: %w", ErrMissing)
	for _, err := range []error{ErrMissing, wrapped, errors.Join(wrapped, ErrMissing)} {
		if !OnlyMissing(err) {
			t.Errorf("rejected absence %v", err)
		}
	}
	for _, err := range []error{
		nil, ErrUnsupported, context.Canceled,
		fmt.Errorf("lookup: %w", errors.Join(wrapped, context.DeadlineExceeded)),
		errors.Join(wrapped, errors.Join(ErrMissing, ErrIncomplete)),
	} {
		if OnlyMissing(err) {
			t.Errorf("lost failure %v", err)
		}
	}
}

func TestParseOIDBoundaries(t *testing.T) {
	for input, want := range map[string]OID{
		".02.004294967295.000": "2.4294967295.0",
		"00.039":               "0.39", "1.0": "1.0", ".1.03.006": "1.3.6",
	} {
		if got, err := ParseOID(input); err != nil || got != want {
			t.Errorf("%s -> %q, %v", input, got, err)
		}
	}
	longest := "2" + strings.Repeat(".4294967295", MaxArcs-1)
	if got, err := ParseOID(longest); err != nil || string(got) != longest {
		t.Fatal(got, err)
	}
	for _, input := range []string{"", ".", "1", "1.", "1.0.", "..1.2", "2..3", "1.+2", "1. 1", "1.00040", "2.4294967296", longest + ".0"} {
		if _, err := ParseOID(input); !errors.Is(err, ErrInvalidOID) {
			t.Errorf("expected invalid OID for %q, got %v", input, err)
		}
	}
}

func FuzzValidIndex(f *testing.F) {
	for _, seed := range []string{"", "0", "0.0", ".0", "01", "42.", "1.2.3", "4294967295", "4294967296", strings.Repeat("0.", 126) + "0"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, input string) {
		if len(input) > MaxArcs*11+1 {
			return
		}
		const prefix = "1.3.6."
		oid, err := ParseOID(prefix + input)
		want := err == nil && string(oid) == prefix+input
		var arcs [MaxArcs - 3]uint32
		n := DecodeIndex(arcs[:], Index(input))
		if ValidIndex(Index(input), len(arcs)) != want || (n != 0) != want {
			t.Fatalf("index=%q, parsed=%q, err=%v", input, oid, err)
		}
		if want && (n != 1+strings.Count(input, ".") || DecodeIndex(arcs[:n-1], Index(input)) != 0) {
			t.Fatalf("index=%q, count=%d", input, n)
		}
	})
}
