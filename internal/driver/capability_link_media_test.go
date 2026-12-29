package driver

import (
	"errors"
	"testing"
)

func TestMediaCompoundKeys(t *testing.T) {
	t.Parallel()
	f := newSwitchFixture(t, "")
	f.put(t, mauInterface, "4.1", capUint(4))
	f.put(t, mauInterface, "4.2", capUint(4))
	f.put(t, mauActiveType, "4.1", Value{Kind: ObjectID, OID: "1.3.6.1.2.1.26.4.15"})
	f.put(t, mauActiveType, "4.2", Value{Kind: ObjectID, OID: "1.3.6.1.2.1.26.4.999"})
	f.put(t, mauConfiguredType, "4.1", Value{Kind: ObjectID, OID: ".1.3.6.1.2.1.26.4.30"})
	f.put(t, mauConfiguredType, "4.2", Value{Kind: ObjectID, OID: "1.3.6.1.2.1.26.4.41"})
	f.put(t, mauAuto, "4.1", capUint(2))
	f.put(t, mauAuto, "4.2", capUint(1))
	result, err := f.client(t).Media(t.Context())
	if err != nil || result.Completion != Complete || len(result.Data) != 2 {
		t.Fatal(result, err)
	}
	a, b := result.Data[0], result.Data[1]
	if a.Key.Interface != 4 || a.Key.Index != 1 || a.Active.Value.Speed.Value != 100_000_000 || a.Active.Value.Duplex.Value != "half" || a.Configured.Value.Speed.Value != 1_000_000_000 || a.Configured.Value.Duplex.Value != "full" || a.AutoNegotiation.Value {
		t.Fatal(a)
	}
	if b.Key.Interface != 4 || b.Key.Index != 2 || b.Active.Value.Speed.State != Unknown || b.Active.Value.Type != "1.3.6.1.2.1.26.4.999" || b.Configured.Value.Speed.Value != 10_000_000_000 || !b.AutoNegotiation.Value {
		t.Fatal(b)
	}
	f.put(t, mauInterface, "5.1", capUint(9))
	f.put(t, mauInterface, "6.1", capUint(6))
	f.put(t, mauAuto, "6.1", capUint(3))
	result, err = f.client(t).Media(t.Context())
	if !errors.Is(err, ErrMalformed) || result.Completion != Partial || len(result.Data) != 3 || result.Data[2].AutoNegotiation.State != Invalid {
		t.Fatal(result, err)
	}
}

func TestMediaFallbackRequiresCoverage(t *testing.T) {
	t.Parallel()
	f := newSwitchFixture(t, "", mauConfiguredType, mauActiveType, mauAuto)
	f.put(t, mauInterface, "4.2", capUint(4))
	f.put(t, mauAdvertisedBits, "4.2", capUint(1<<11))
	result, err := f.client(t).Media(t.Context())
	if err != nil || result.Completion != Complete || result.Data[0].Advertised.Value != 1<<11 || result.Data[0].Configured.State != Absent {
		t.Fatal(result, err)
	}
	f.tables[switchRoot(t, mauConfiguredType)] = Partial
	result, err = f.client(t).Media(t.Context())
	if !errors.Is(err, ErrIncomplete) || result.Completion != Partial || result.Data[0].Advertised.State != Unknown {
		t.Fatal(result, err)
	}
}

func TestStackLinks(t *testing.T) {
	t.Parallel()
	f := newSwitchFixture(t, "")
	f.put(t, ifStackStatus, "0.3", capUint(1))
	f.put(t, ifStackStatus, "3.0", capUint(1))
	f.put(t, ifStackStatus, "55.3", capUint(1))
	f.put(t, ifStackStatus, "55.7", capUint(1))
	f.put(t, ifStackStatus, "56.3", capUint(2))
	f.put(t, ifStackStatus, "57.3", capUint(1))
	s, err := f.client(t).Stack(t.Context())
	if err != nil || len(s.Data) != 3 || s.Data[0].Higher != 55 || s.Data[0].Lower != 3 || s.Data[1].Lower != 7 || s.Data[2].Higher != 57 {
		t.Fatal(s, err)
	}
	f.put(t, ifStackStatus, "58.58", capUint(1))
	s, err = f.client(t).Stack(t.Context())
	if !errors.Is(err, ErrMalformed) || s.Completion != Partial || len(s.Data) != 3 {
		t.Fatal(s, err)
	}
}

func TestSTPProtection(t *testing.T) {
	t.Parallel()
	f := newSwitchFixture(t, "layer3.nexus")
	f.put(t, dot1dBasePortIfIndex, "4", capUint(24))
	f.put(t, dot1dBasePortIfIndex, "5", capUint(25))
	f.put(t, rootGuard, "4", capUint(2))
	f.put(t, loopGuard, "4", capUint(1))
	f.put(t, guardMode, "4", capUint(1))
	f.put(t, filterMode, "4", capUint(2))
	s, err := f.client(t).Protection(t.Context())
	if err != nil || s.Completion != Complete || len(s.Data) != 1 {
		t.Fatal(s, err)
	}
	p := s.Data[0]
	if p.Interface.Value != 24 || p.Port != 4 || p.RootGuard.Value || !p.LoopGuard.Value || p.BPDUGuard.Configured.Value != 1 || !p.BPDUGuard.Effective.Value || p.BPDUFilter.Effective.Value {
		t.Fatal(p)
	}
	f.put(t, guardMode, "5", capUint(3))
	f.put(t, filterMode, "5", capUint(3))
	f.put(t, guardDefault, "", capUint(2))
	s, err = f.client(t).Protection(t.Context())
	if !errors.Is(err, ErrOfflineMiss) || s.Completion != Partial || s.Data[1].BPDUFilter.Effective.State != Unknown {
		t.Fatal(s, err)
	}
	f.put(t, filterDefault, "", capUint(1))
	s, err = f.client(t).Protection(t.Context())
	if err != nil || s.Completion != Complete || len(s.Data) != 2 {
		t.Fatal(s, err)
	}
	p = s.Data[1]
	if p.Interface.Value != 25 || p.BPDUGuard.Configured.Value != 3 || p.BPDUGuard.Effective.State != Present || p.BPDUGuard.Effective.Value || !p.BPDUFilter.Effective.Value || p.LoopGuard.State != Absent {
		t.Fatal(p)
	}
	f.put(t, loopGuard, "9", capUint(1))
	s, err = f.client(t).Protection(t.Context())
	if !errors.Is(err, ErrIncomplete) || s.Completion != Partial || len(s.Data) != 3 || s.Data[2].Interface.State != Absent {
		t.Fatal(s, err)
	}
	f.id = ""
	if _, err = f.client(t).Protection(t.Context()); !errors.Is(err, ErrUnsupported) {
		t.Fatal(err)
	}
}
