package driver

import (
	"errors"
	"testing"
)

func TestRapidTaggedEvidence(t *testing.T) {
	t.Parallel()
	tagged := Field[bool]{State: Present, Value: true}
	native := Field[bool]{State: Present}
	invalid := Field[bool]{State: Invalid}
	for _, tc := range []struct {
		name                    string
		mode, kind, untag, pvid uint64
		want                    Field[bool]
	}{
		{"trunk fallback", 0, 2, 0, 0, tagged},
		{"explicit mode takes priority", 2, 2, 0, 10, native},
		{"default untag disabled", 1, 1, 2, 100, tagged},
		{"legacy absent flag", 1, 1, 0, 100, tagged},
		{"default VLAN only", 1, 1, 1, 10, tagged},
		{"selective tagging needs PVID", 4, 2, 0, 0, Field[bool]{State: Unknown}},
		{"invalid mode", 5, 2, 0, 100, invalid},
		{"invalid port type", 0, 3, 0, 10, invalid},
		{"invalid native flag", 1, 2, 3, 100, invalid},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newSwitchFixture(t, "rapidcity", rapidTag, rapidUntagDefault)
			f.put(t, rapidVLANMembers, "100", capBytes(1))
			f.put(t, rapidPVID, "7", capUint(tc.pvid))
			f.put(t, rapidType, "7", capUint(tc.kind))
			if tc.mode != 0 {
				f.put(t, rapidTag, "7", capUint(tc.mode))
			}
			if tc.untag != 0 {
				f.put(t, rapidUntagDefault, "7", capUint(tc.untag))
			}
			got, err := f.client(t).Memberships(t.Context())
			if tc.want.State == Invalid {
				if !errors.Is(err, ErrMalformed) || got.Completion != Partial {
					t.Fatal(got, err)
				}
			} else if err != nil {
				t.Fatal(err)
			}
			if len(got.Data) != 1 || got.Data[0].Tagged() != tc.want {
				t.Fatal(got, err)
			}
		})
	}
}

func TestRapidPartialUntagDefault(t *testing.T) {
	t.Parallel()
	f := newSwitchFixture(t, "rapidcity", rapidType)
	f.put(t, rapidVLANMembers, "100", capBytes(1))
	f.put(t, rapidPVID, "7", capUint(100))
	f.put(t, rapidTag, "7", capUint(1))
	f.tables[switchRoot(t, rapidUntagDefault)] = Partial
	got, err := f.client(t).Memberships(t.Context())
	if !errors.Is(err, ErrIncomplete) || got.Completion != Partial || len(got.Data) != 1 || got.Data[0].Tagged().State != Unknown {
		t.Fatal(got, err)
	}
}
