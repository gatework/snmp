package driver

import (
	"errors"
	"strings"
	"testing"
)

func TestSONiCPortIdentity(t *testing.T) {
	ctx := t.Context()
	c := capClient(t, "", nil,
		capRecord{ifIndex, "1", capUint(0)}, capRecord{ifIndex, "9", capUint(8)},
		capRecord{ifDescr, "1", capText("Ethernet0")}, capRecord{ifDescr, "9", capText("Ethernet8")},
		capRecord{ifName, "9", capText("eth8")}, capRecord{ifHCInOctets, "9", capUint(73)},
		capRecord{ifOperStatus, "9", capUint(1)}, capRecord{ifSpeed, "9", capUint(1000)})
	if _, err := c.Interface(ctx, 9); !errors.Is(err, ErrMalformed) {
		t.Fatalf("standard accepted mismatched ifIndex: %v", err)
	}
	c.profile.Store(&Profile{Driver: "layer3.sonic"})
	row, err := c.Interface(ctx, 9)
	if err != nil || row.Data.Index != 9 || row.Data.Description.Value != "Ethernet8" || row.Data.Name.Value != "eth8" {
		t.Error(row, err)
	}
	list, err := c.Interfaces(ctx)
	if err != nil || len(list.Data) != 2 || list.Data[0].Index != 1 || list.Data[1] != row.Data {
		t.Error(list, err)
	}
	states, err := c.PortStates(ctx)
	if err != nil || len(states.Data) != 2 || states.Data[1].Index != 9 || states.Data[1].OperStatus.Value != 1 {
		t.Error(states, err)
	}
	for _, ids := range [][]IfIndex{nil, {9}} {
		counts, err := c.Counters(ctx, ids...)
		if err != nil || len(counts.Data) != 2-len(ids) || counts.Data[len(counts.Data)-1].Index != 9 || counts.Data[len(counts.Data)-1].In.Octets.Value.Value != 73 {
			t.Error(counts, err)
		}
	}
	if _, err := c.Interface(ctx, 8); !errors.Is(err, ErrMissing) {
		t.Fatal(err)
	}
}

func TestSONiCPortIdentityRequiresDescription(t *testing.T) {
	c := capClient(t, "", map[Symbol]Completion{ifDescr: Partial}, capRecord{ifDescr, "9", capText("Ethernet8")}, capRecord{ifDescr, "10", capUint(7)})
	c.profile.Store(&Profile{Driver: "layer3.sonic"})
	rows, err := c.Interfaces(t.Context())
	if !errors.Is(err, ErrIncomplete) || rows.Completion != Partial || len(rows.Data) != 1 || rows.Data[0].Index != 9 {
		t.Fatal(rows, err)
	}
	if _, err := c.Interface(t.Context(), 10); !errors.Is(err, ErrMalformed) {
		t.Fatal(err)
	}
}

func TestSONiCIdentitySize(t *testing.T) {
	ctx := t.Context()
	c := capClient(t, "", nil, capRecord{ifDescr, "3", capText(strings.Repeat("a", 255))}, capRecord{ifDescr, "4", capText(strings.Repeat("b", 256))})
	c.profile.Store(&Profile{Driver: "layer3.sonic"})
	if _, err := c.Interface(ctx, 3); err != nil {
		t.Error(err)
	}
	if _, err := c.Interface(ctx, 4); !errors.Is(err, ErrMalformed) {
		t.Error("oversized instance accepted", err)
	}
	if rows, err := c.Interfaces(ctx); !errors.Is(err, ErrMalformed) || len(rows.Data) != 1 || rows.Data[0].Index != 3 {
		t.Error("list", rows.Completion, err)
	}
	if rows, err := c.PortStates(ctx); !errors.Is(err, ErrMalformed) || len(rows.Data) != 1 || rows.Data[0].Index != 3 {
		t.Error("states", rows.Completion, err)
	}
	if rows, err := c.Counters(ctx); !errors.Is(err, ErrMalformed) || len(rows.Data) != 1 || rows.Data[0].Index != 3 {
		t.Error("counters", rows.Completion, err)
	}
}
