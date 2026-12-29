package capability

import (
	"slices"
	"testing"
)

func TestAddress(t *testing.T) {
	for _, s := range []string{"", "01.4.0.0.0.0", "1.4.256.0.0.0", "2.4.0.0.0.0", "1.5.0.0.0.0", "3.8.0.0.0.0.0.0.0", "4.0", "0.0", "-1", "4294967296"} {
		arcs, ok := Arcs(s)
		if _, _, valid := Address(arcs); ok && valid {
			t.Errorf("accepted %q", s)
		}
	}
	arcs, _ := Arcs("3.8.192.0.2.1.0.0.1.2")
	if a, zone, ok := Address(arcs); !ok || zone != 258 || a.String() != "192.0.2.1" {
		t.Fatal(a, zone, ok)
	}
}

func TestRoute(t *testing.T) {
	for _, s := range []string{
		"1.4.192.0.2.1.24.2.0.0.0.0",
		"1.4.192.0.2.0.33.2.0.0.0.0",
		"1.4.192.0.2.0.24.2.1.40.0.0",
		"1.4.192.0.2.0.24.1.0.0.0",
		"1.4.192.0.2.0.24.2.0.0.1.4.192.0.2",
	} {
		arcs, _ := Arcs(s)
		if path, ok := Route(arcs); ok {
			t.Errorf("accepted %q as %+v", s, path)
		}
	}
}

func TestInstance(t *testing.T) {
	for _, tc := range []struct {
		index string
		tail  int
		name  string
		rest  []uint32
	}{
		{"3.114.101.100.44.2", 2, "red", []uint32{44, 2}},
		{"114.101.100.0.0.0.44.2", 2, "red", []uint32{44, 2}},
		{"0", 0, "", nil},
		{"114.101.100.50", 0, "red2", nil},
	} {
		arcs, _ := Arcs(tc.index)
		name, rest, ok := Instance(arcs, tc.tail)
		if !ok || name != tc.name || !slices.Equal(rest, tc.rest) {
			t.Fatal(tc, name, rest)
		}
	}
}

func FuzzIndexes(f *testing.F) {
	for _, s := range []string{"", "1.4.192.0.2.1", "1.4.192.0.2.0.24.2.0.0.1.4.192.0.2.1", "114.101.100.0.0.0.44.2"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		arcs, ok := Arcs(s)
		if !ok {
			return
		}
		if a, _, ok := Address(arcs); ok && !a.IsValid() {
			t.Fatal(a)
		}
		if p, ok := Route(arcs); ok && !p.Destination.IsValid() {
			t.Fatal(p)
		}
		for n := range 3 {
			if _, rest, ok := Instance(arcs, n); ok && len(rest) != n {
				t.Fatal(rest)
			}
		}
	})
}
