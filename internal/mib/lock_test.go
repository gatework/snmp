package mib

import (
	"encoding/json"
	"slices"
	"testing"
)

func TestArchiveSegments(t *testing.T) {
	t.Parallel()
	var meta Manifest
	if err := json.Unmarshal(metadata, &meta); err != nil {
		t.Fatal(err)
	}
	segments := make([]Segment, 0, len(meta.Modules))
	for name, seg := range meta.Modules {
		if seg.Offset < 0 || seg.Length <= 0 || seg.Offset > len(archive)-seg.Length {
			t.Fatal("invalid segment", name)
		}
		segments = append(segments, seg)
	}
	slices.SortFunc(segments, func(a, b Segment) int { return a.Offset - b.Offset })
	offset := 0
	for _, seg := range segments {
		if seg.Offset != offset {
			t.Fatal("discontinuous MIB archive", offset)
		}
		offset += seg.Length
	}
	if offset != len(archive) {
		t.Fatal("trailing MIB data")
	}
}
