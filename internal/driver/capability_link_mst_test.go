package driver

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

func TestMSTComponentNamespaces(t *testing.T) {
	t.Parallel()
	f := newSwitchFixture(t, "")
	f.put(t, mstName, "1", capText(strings.Repeat("a", 32)))
	f.put(t, mstName, "2", capText(strings.Repeat("b", 32)))
	f.put(t, mstDigest, "1", capText(strings.Repeat("\x01", 16)))
	f.put(t, mstRevision, "1", capUint(0))
	f.put(t, mstRevision, "2", capUint(15))
	f.put(t, mstVLANv2, "1.7", capUint(0))
	f.put(t, mstVLANv2, "2.7", capUint(19))
	f.put(t, mstVLANv2, "2.4294967295", capUint(4095))
	c := f.client(t)
	regions, err := c.MSTRegions(t.Context())
	if err != nil || regions.Completion != Complete || len(regions.Data) != 2 || regions.Data[0].Revision.State != Present || regions.Data[0].Revision.Value != 0 || regions.Data[1].Digest.State != Absent {
		t.Fatal(regions, err)
	}
	rows, err := c.MSTAssignments(t.Context())
	if err != nil || len(rows.Data) != 3 || rows.Data[0].Instance != 0 || rows.Data[1].Instance != 19 || rows.Data[1].Component.Value != 2 || rows.Data[2].VLAN != 4294967295 {
		t.Fatal(rows, err)
	}
	f.tables[switchRoot(t, mstVLANv2)] = Partial
	f.put(t, mstVLAN, "1.7", capUint(2))
	rows, err = f.client(t).MSTAssignments(t.Context())
	if !errors.Is(err, ErrIncomplete) || len(rows.Data) != 3 || rows.Data[0].Instance != 0 {
		t.Fatal(rows, err)
	}
}

func TestCiscoMSTAssignments(t *testing.T) {
	t.Parallel()
	f := newSwitchFixture(t, "layer3.nexus")
	f.put(t, ciscoMSTName, "", capText("region-1"))
	f.put(t, ciscoMSTRevision, "", capUint(0))
	f.put(t, ciscoMSTDigest, "", capBytes(bytes.Repeat([]byte{0xab}, 16)...))
	f.put(t, ciscoMSTLow, "0", capBytes(0xf0))
	f.put(t, ciscoMSTLow, "5", capBytes(0x0c))
	f.put(t, ciscoMSTHigh, "5", capBytes(0x80))
	c := f.client(t)
	regions, err := c.MSTRegions(t.Context())
	if err != nil || len(regions.Data) != 1 || regions.Data[0].Component.State != Absent || regions.Data[0].Revision.State != Present || regions.Data[0].Digest.Value[15] != 0xab {
		t.Fatal(regions, err)
	}
	rows, err := c.MSTAssignments(t.Context())
	if err != nil || len(rows.Data) != 6 || rows.Data[0].VLAN != 1 || rows.Data[0].Instance != 0 || rows.Data[3].VLAN != 4 || rows.Data[3].Instance != 5 || rows.Data[5].VLAN != 2048 {
		t.Fatal(rows, err)
	}
	f.put(t, ciscoMSTLow, "6", capBytes(0x08))
	rows, err = f.client(t).MSTAssignments(t.Context())
	if !errors.Is(err, ErrMalformed) || rows.Completion != Partial || len(rows.Data) != 5 || rows.Data[3].VLAN != 5 {
		t.Fatal(rows, err)
	}
}
