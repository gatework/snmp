package switching

import (
	"errors"
	"slices"
	"testing"

	"github.com/gatework/snmp/internal/model"
)

func TestAttachments(t *testing.T) {
	t.Parallel()
	var a Attachments
	if !a.Add("private", 20, 8) || !a.Add("private", 20, 6) || !a.Add("standard", 20, 9) || !a.Add("standard", 30, 8) {
		t.Fatal("lower-priority table conflicted with a selected group")
	}
	got := a.Groups()
	if len(got) != 1 || got[0].Interface != 20 || !slices.Equal(got[0].Members, []model.IfIndex{6, 8}) {
		t.Fatal(got)
	}
	got[0].Members[0] = 9
	if next := a.Groups(); next[0].Members[0] != 6 {
		t.Fatal(next)
	}
	if a.Add("private", 30, 8) {
		t.Fatal("contradictory source admitted")
	}
	a.Add("standard", 40, 8)
	got = a.Groups()
	if len(got) != 1 || !slices.Equal(got[0].Members, []model.IfIndex{6}) {
		t.Fatal(got)
	}
}

func TestProfileComposition(t *testing.T) {
	t.Parallel()
	for _, id := range []string{"", "standard", "layer3.nexus.extra", "unrecognized"} {
		if p := For(id); p != (Profile{}) {
			t.Fatal(id, p)
		}
	}
	if p := For("layer3.nexus"); p.Domains != VPC || p.Members != CiscoMembers || !p.STPProtection || !p.PortSecurity || !p.Authorization {
		t.Fatal(p)
	}
	if p := For("layer2.c1900"); p.Domains != 0 || p.Members != CiscoMembers || !p.STPProtection || p.PortSecurity || p.Authorization {
		t.Fatal(p)
	}
	if p := For("layer3.voss"); p.Domains != RapidIST || p.IST {
		t.Fatal(p)
	}
}

func TestUnobservedUntagged(t *testing.T) {
	t.Parallel()
	for _, state := range []model.State{model.Unknown, model.Absent, model.Invalid, model.Present} {
		m := Membership{Untagged: model.Field[bool]{State: state}}
		got := m.Tagged()
		if got.State != state || got.Value != (state == model.Present) {
			t.Fatal(got)
		}
	}
}

func FuzzFDBIdentity(f *testing.F) {
	f.Add("0.0.1.2.3.4.5", true)
	f.Add("0.1.2.3.4.5", false)
	f.Add("1.02.3.4.5.6", false)
	f.Add("1.2.3.4.5.6.256", true)
	f.Fuzz(func(t *testing.T, raw string, database bool) {
		key, err := ParseFDBIndex(model.Index(raw), database)
		if err != nil {
			if !errors.Is(err, model.ErrMalformed) {
				t.Fatal(err)
			}
			return
		}
		if database && key.ID.State != model.Present || !database && key.ID.State != model.Absent {
			t.Fatal(key)
		}
	})
}
