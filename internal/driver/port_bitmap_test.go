package driver

import (
	"errors"
	"testing"
)

func TestMembershipPortListWidth(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name      string
		plain     []byte
		last      Field[bool]
		malformed bool
	}{
		{"short", []byte{0x80}, Field[bool]{State: Invalid}, true},
		{"tagged", []byte{0x80, 0}, Field[bool]{State: Present}, false},
		{"untagged", []byte{0x80, 0x80}, Field[bool]{State: Present, Value: true}, false},
		{"outside egress", []byte{0x80, 0x40}, Field[bool]{State: Present}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newSwitchFixture(t, "", dot1qVLANCurrentEgressPorts)
			f.put(t, dot1dBasePortIfIndex, "1", capUint(41))
			f.put(t, dot1dBasePortIfIndex, "9", capUint(42))
			for _, k := range []Index{"1", "9"} {
				f.put(t, dot1qPvid, k, capUint(10))
			}
			f.put(t, dot1qVLANStaticEgressPorts, "100", capBytes(0x80, 0x80))
			f.put(t, dot1qVLANStaticUntaggedPorts, "100", capBytes(tc.plain...))
			c := f.client(t)
			g, err := c.Memberships(t.Context())
			if tc.malformed {
				if !errors.Is(err, ErrMalformed) || g.Completion != Partial {
					t.Fatal(g, err)
				}
			} else if err != nil || g.Completion != Complete {
				t.Fatal(g, err)
			}
			if len(g.Data) != 2 || g.Data[0].Untagged != (Field[bool]{State: Present, Value: true}) || g.Data[1].Untagged != tc.last {
				t.Fatal(g, err)
			}
			s, err := c.AccessVLAN(t.Context(), 42, 100)
			if s.Data.StaticUntagged != tc.last || errors.Is(err, ErrMalformed) != (tc.last.State == Invalid) {
				t.Fatal(s, err)
			}
		})
	}
}
