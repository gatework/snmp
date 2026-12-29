package driver

import (
	"errors"
	"math"
	"slices"
	"testing"
)

func TestPortSecurityConfiguration(t *testing.T) {
	t.Parallel()
	f := newSwitchFixture(t, "layer3.ciscoswitch")
	f.put(t, cpsEnable, "9", capUint(1))
	f.put(t, cpsEnable, "10", capUint(2))
	f.put(t, cpsSticky, "9", capUint(2))
	f.put(t, cpsStatus, "9", capUint(3))
	f.put(t, cpsAction, "9", capUint(1))
	f.put(t, cpsMaximum, "9", capUint(8))
	f.put(t, cpsCurrent, "9", capUint(0))
	f.put(t, cpsCount, "9", capUint(math.MaxUint32))
	f.put(t, cpsMAC, "9", capText("\x02\x00\x00\x00\x00\x01"))
	c := f.client(t)
	s, err := c.PortSecurity(t.Context())
	if err != nil || s.Completion != Complete || len(s.Data) != 2 {
		t.Fatal(s, err)
	}
	p, q := s.Data[0], s.Data[1]
	if p.Interface != 9 || !p.Enabled.Value || p.Sticky.State != Present || p.Sticky.Value || p.Status.Value != 3 || p.ViolationAction.Value != 1 ||
		p.SecureMACCount.State != Present || p.SecureMACCount.Value != 0 || p.MaxSecureMACs.Value != 8 || p.ViolationCount.Value != math.MaxUint32 || p.LastMAC.Value.String() != "02:00:00:00:00:01" {
		t.Fatal(p)
	}
	if q.Interface != 10 || q.Enabled.State != Present || q.Enabled.Value || q.Status.State != Absent {
		t.Fatal(q)
	}
	p.LastMAC.Value[0] = 1
	again, err := c.PortSecurity(t.Context())
	if err != nil || again.Data[0].LastMAC.Value[0] != 2 {
		t.Fatal("MAC mutation escaped", err)
	}
}

func TestPortSecurityIncomplete(t *testing.T) {
	t.Parallel()
	f := newSwitchFixture(t, "layer3.c6500")
	f.put(t, cpsEnable, "9", capUint(1))
	f.put(t, cpsSticky, "9", capUint(0))
	f.put(t, cpsMAC, "9", capText("bad"))
	f.put(t, cpsCurrent, "9", capUint(math.MaxUint32))
	f.put(t, cpsMaximum, "9", capUint(0))
	f.put(t, cafSessionVLAN, "9.1", capUint(4095))
	f.put(t, cafSessionVLAN, "9.2", capUint(4096))
	f.put(t, cafSessionVLAN, "9.3", capText("1"))
	f.put(t, disableCause, "9.30", capUint(2))
	f.put(t, disableCause, "9.45", capText("bad"))
	f.put(t, disableCause, "9.4096", capUint(2))
	c := f.client(t)
	ports, err := c.PortSecurity(t.Context())
	if !errors.Is(err, ErrMalformed) || !errors.Is(err, ErrOfflineMiss) || ports.Completion != Partial || len(ports.Data) != 1 {
		t.Fatal(ports, err)
	}
	p := ports.Data[0]
	if !p.Enabled.Value || p.Sticky.State != Invalid || p.LastMAC.State != Invalid || p.Status.State != Unknown || p.SecureMACCount.State != Invalid || p.MaxSecureMACs.State != Invalid {
		t.Fatal(p)
	}
	vlans, err := c.AuthorizedVLANs(t.Context())
	if !errors.Is(err, ErrMalformed) || vlans.Completion != Partial || len(vlans.Data) != 1 || !slices.Equal(vlans.Data[0].VLANs, []VLANIndex{4095}) {
		t.Fatal(vlans, err)
	}
	causes, err := c.ErrorDisabled(t.Context())
	if !errors.Is(err, ErrMalformed) || causes.Completion != Partial || len(causes.Data) != 2 || causes.Data[0].CauseID.Value != 2 || causes.Data[1].Cause.State != Invalid {
		t.Fatal(causes, err)
	}
}

func TestPortSecurityPartialSessions(t *testing.T) {
	t.Parallel()
	f := newSwitchFixture(t, "layer3.c3550")
	f.put(t, cafSessionVLAN, "1.2", capUint(17))
	f.put(t, disableCause, "1.2", capUint(2))
	for oid := range f.tables {
		f.tables[oid] = Partial
	}
	c := f.client(t)
	vlans, err := c.AuthorizedVLANs(t.Context())
	if !errors.Is(err, ErrIncomplete) || vlans.Completion != Partial || len(vlans.Data) != 1 {
		t.Fatal(vlans, err)
	}
	causes, err := c.ErrorDisabled(t.Context())
	if !errors.Is(err, ErrIncomplete) || causes.Completion != Partial || len(causes.Data) != 1 {
		t.Fatal(causes, err)
	}
}

func TestPortSecurityInvalidIndexes(t *testing.T) {
	t.Parallel()
	f := newSwitchFixture(t, "layer3.nexus", cafSessionMAC, cafSessionStatus)
	f.put(t, cafSessionVLAN, "4.255", capUint(7))
	f.put(t, cafSessionVLAN, "4.256", capUint(11))
	f.put(t, cafSessionVLAN, "5", capUint(9))
	f.put(t, disableCause, "5", capUint(3))
	f.put(t, disableCause, "5.0", capUint(2))
	c := f.client(t)
	vlans, err := c.AuthorizedVLANs(t.Context())
	if !errors.Is(err, ErrMalformed) || vlans.Completion != Partial || len(vlans.Data) != 1 || !slices.Equal(vlans.Data[0].VLANs, []VLANIndex{7}) {
		t.Fatal(vlans, err)
	}
	disabled, err := c.ErrorDisabled(t.Context())
	if !errors.Is(err, ErrMalformed) || disabled.Completion != Partial || len(disabled.Data) != 1 || disabled.Data[0].Cause.Value != "bpduGuard" {
		t.Fatal(disabled, err)
	}
}

func TestAuthorizationSessionIDs(t *testing.T) {
	t.Parallel()
	f := newSwitchFixture(t, "layer3.nexus", cafSessionMAC, cafSessionStatus)
	f.put(t, cafSessionVLAN, "4.0.255", capUint(0))
	f.put(t, cafSessionVLAN, "4.1.255", capUint(23))
	f.put(t, cafSessionVLAN, "4.5.7", capUint(7))
	f.put(t, cafSessionVLAN, "4.5.8", capUint(23))
	c := f.client(t)
	s, err := c.AuthorizationSessions(t.Context())
	if err != nil || len(s.Data) != 4 || s.Data[0].ID != "\x00\xff" || s.Data[0].VLAN.State != Present || s.Data[0].VLAN.Value != 0 || s.Data[1].ID != "\x01\xff" {
		t.Fatal(s, err)
	}
	out, err := c.AuthorizedVLANs(t.Context())
	if err != nil || len(out.Data) != 1 || !slices.Equal(out.Data[0].VLANs, []VLANIndex{7, 23}) {
		t.Fatal(out, err)
	}
}

func TestAuthorizationSourcesDoNotCrossSessions(t *testing.T) {
	f := newSwitchFixture(t, "layer3.nexus", cafSessionVLAN)
	f.put(t, cafSessionMAC, "4.0.255", capBytes(0, 1, 2, 3, 4, 5))
	f.put(t, cafSessionStatus, "4.0.254", capUint(6))
	f.put(t, cafSessionStatus, "4.0.255", capUint(4))
	s, err := f.client(t).AuthorizationSessions(t.Context())
	if err != nil || len(s.Data) != 2 || s.Data[0].ClientMAC.State != Absent || s.Data[1].ClientMAC.State != Present || s.Data[1].Status.Value != 4 {
		t.Fatal(s, err)
	}
}
