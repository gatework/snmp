package driver

import (
	"errors"
	"testing"
)

func TestResourceUsage(t *testing.T) {
	const class = "layer3.cisco"
	coverage := map[OID]Completion{}
	var records []VarBind
	add := func(key string, v Value, suffix string) {
		b, ok := Lookup(class, key)
		if !ok || !b.Readable() {
			t.Fatal(key, b)
		}
		id := OID(b.OID)
		if suffix != "" {
			coverage[id] = Complete
			id += "." + OID(suffix)
		}
		records = append(records, VarBind{OID: id, Value: v})
	}
	add("rom_id", capText("Boot Version 12.3R, build 45"), "")
	add("ios_cpu", capUint(0), "")
	add("ios_cpu_1min", Value{Kind: Missing}, "")
	add("ios_cpu_5min", capUint(32), "")
	add("cat_cpu_1min", capUint(23), "")
	add("cisco_mem_free", capUint(25), "1")
	add("cisco_mem_free", capUint(0), "2")
	add("cisco_mem_used", capUint(35), "1")
	add("cisco_mem_used", capUint(42), "3")
	add("cisco_flash_size", capUint(50), "1")
	add("cisco_flash_size", capUint(98), "2")
	c := observedClient(t, records, coverage)
	if _, err := c.Resources(t.Context()); !errors.Is(err, ErrUnsupported) {
		t.Fatal(err)
	}
	c.profile.Store(&Profile{Driver: class})
	s, err := c.Resources(t.Context())
	if err != nil || s.Data.Busy5s.State != Present || s.Data.Busy5s.Value != 0 || s.Data.TotalBytes.Value != 60 || s.Data.UsedBytes.Value != 77 || s.Data.FlashBytes.Value != 148 {
		t.Fatal(s, err)
	}
	coverage[nativeObject(poolUsed).OID] = Partial
	c = observedClient(t, records, coverage)
	c.profile.Store(&Profile{Driver: class})
	s, err = c.Resources(t.Context())
	if !errors.Is(err, ErrIncomplete) || s.Completion != Partial || s.Data.TotalBytes.State == Present || s.Data.FreeBytes.Value != 25 {
		t.Fatal(s, err)
	}
}
