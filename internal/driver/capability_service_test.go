package driver

import (
	"context"
	"errors"
	"testing"
)

type overlayReader struct {
	reads   []OID
	walks   []OID
	cfg     string
	missing bool
}

func (r *overlayReader) Read(_ context.Context, o OID) (Value, error) {
	r.reads = append(r.reads, o)
	if len(r.reads) == 1 {
		return capText(r.cfg), nil
	}
	if r.missing {
		return Value{}, ErrMissing
	}
	return capUint(100), nil
}

func (*overlayReader) Walk(context.Context, OID, func(Index, Value) error) (Observation, error) {
	panic("overlay tables require GETNEXT")
}

func (r *overlayReader) WalkNext(_ context.Context, o OID, yield func(Index, Value) error) (Observation, error) {
	r.walks = append(r.walks, o)
	n := uint64(100)
	if len(r.walks) == 2 {
		n = 2
	}
	return Observation{Completion: Complete}, yield("1.12345", capUint(n))
}

func TestCapabilityOverlayProbe(t *testing.T) {
	for _, tc := range []struct {
		cfg                string
		missing            bool
		reads, walks, rows int
		failure            error
	}{
		{"12345,12346", false, 2, 2, 1, nil},
		{"12345", true, 2, 0, 0, ErrMissing},
		{"--", false, 1, 0, 0, nil},
		{"n/a", false, 1, 0, 0, ErrMalformed},
	} {
		t.Run(tc.cfg, func(t *testing.T) {
			r := &overlayReader{cfg: tc.cfg, missing: tc.missing}
			c, err := New(r)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := c.ServiceBindings(t.Context()); !errors.Is(err, ErrUnsupported) || len(r.reads) != 0 {
				t.Fatal(err, r)
			}
			c.profile.Store(&Profile{Driver: "layer3.nexus"})
			s, err := c.ServiceBindings(t.Context())
			if !errors.Is(err, tc.failure) || len(s.Data) != tc.rows || len(r.reads) != tc.reads || len(r.walks) != tc.walks {
				t.Fatal(s, err, r)
			}
			if len(r.reads) == 2 && r.reads[1] != "1.3.6.1.4.1.9.9.820.1.1.2.1.4.1.12345" {
				t.Fatal(r.reads)
			}
		})
	}
}

func TestCapabilityOverlayReplay(t *testing.T) {
	records := []capRecord{
		{cnvoVNetVLAN, "1.10000", capUint(300)}, {cnvoVNetVNIType, "1.10000", capUint(2)},
		{cnvoVNetVLAN, "1.10001", capUint(100)}, {cnvoVNetVNIType, "1.10001", capUint(3)},
	}
	c := capClient(t, "layer3.nexus", nil, records...)
	s, err := c.ServiceBindings(t.Context())
	if err != nil || len(s.Data) != 1 || s.Data[0].VNI != 10000 || s.Data[0].VLAN != 300 {
		t.Fatal(s, err)
	}
	c = capClient(t, "layer3.nexus", map[Symbol]Completion{cnvoVNetVNIType: Partial}, records...)
	s, err = c.ServiceBindings(t.Context())
	if !errors.Is(err, ErrIncomplete) || s.Completion != Partial || len(s.Data) != 1 {
		t.Fatal(s, err)
	}
}
