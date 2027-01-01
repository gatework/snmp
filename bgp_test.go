package snmp_test

import (
	"context"
	"errors"
	"math"
	"net/netip"
	"testing"
	"time"

	"github.com/gatework/snmp"
)

const (
	bgpEntry   snmp.OID    = "1.3.6.1.2.1.15.3.1"
	cbgpEntry  snmp.OID    = "1.3.6.1.4.1.9.9.187.1.2.5.1"
	bgpSource  snmp.Symbol = "BGP4-MIB::bgpPeerState"
	cbgpSource snmp.Symbol = "CISCO-BGP4-MIB::cbgpPeer2State"
)

func bgpInteger(n int64) snmp.Value  { return snmp.Value{Kind: snmp.Integer, Int: n, BERType: 0x02} }
func bgpGauge(n uint64) snmp.Value   { return snmp.Value{Kind: snmp.Unsigned, Uint: n, BERType: 0x42} }
func bgpOctets(b ...byte) snmp.Value { return snmp.Value{Kind: snmp.Octets, Bytes: b, BERType: 0x04} }
func bgpIPv4(b ...byte) snmp.Value   { return snmp.Value{Kind: snmp.Address, Bytes: b, BERType: 0x40} }

func bgpClient(t *testing.T, coverage map[snmp.OID]snmp.Completion, rows ...snmp.VarBind) *snmp.Client {
	t.Helper()
	rows = append(rows,
		snmp.VarBind{OID: "1.3.6.1.2.1.1.1.0", Value: bgpOctets([]byte("Cisco NX-OS demo")...)},
		snmp.VarBind{OID: "1.3.6.1.2.1.1.2.0", Value: snmp.Value{Kind: snmp.ObjectID, OID: "1.3.6.1.4.1.9.1.1"}},
		snmp.VarBind{OID: "1.3.6.1.2.1.1.7.0", Value: bgpInteger(6)},
	)
	replay, err := snmp.NewReplay(rows, coverage, time.Unix(100, 0))
	if err != nil {
		t.Fatal(err)
	}
	client, err := snmp.New(replay)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := client.Close(); err != nil {
			t.Error(err)
		}
	})
	return client
}

func discoverBGP(t *testing.T, client *snmp.Client) snmp.Routing {
	t.Helper()
	d, err := client.Discover(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return d.Routing()
}

func TestBGPStandard(t *testing.T) {
	t.Parallel()
	c := bgpClient(t, map[snmp.OID]snmp.Completion{bgpEntry: snmp.Complete},
		snmp.VarBind{OID: bgpEntry + ".2.192.0.2.10", Value: bgpInteger(1)},
		snmp.VarBind{OID: bgpEntry + ".2.192.0.2.2", Value: bgpInteger(6)},
		snmp.VarBind{OID: bgpEntry + ".3.192.0.2.2", Value: bgpInteger(2)},
		snmp.VarBind{OID: bgpEntry + ".5.192.0.2.2", Value: bgpIPv4(192, 0, 2, 1)},
		snmp.VarBind{OID: bgpEntry + ".1.192.0.2.2", Value: bgpIPv4(198, 51, 100, 2)},
		snmp.VarBind{OID: bgpEntry + ".9.192.0.2.2", Value: bgpInteger(65535)},
		snmp.VarBind{OID: bgpEntry + ".9.192.0.2.3", Value: bgpInteger(1)},
		snmp.VarBind{OID: bgpEntry + ".14.192.0.2.2", Value: bgpOctets(4, 1)},
		snmp.VarBind{OID: bgpEntry + ".16.192.0.2.2", Value: bgpGauge(3600)},
		snmp.VarBind{OID: bgpEntry + ".9.192.0.2.10", Value: bgpInteger(0)},
		snmp.VarBind{OID: bgpEntry + ".14.192.0.2.10", Value: bgpOctets(0, 0)},
	)
	r := c.Device().Routing()
	s, err := r.BGPPeers(t.Context())
	if err != nil || s.Completion != snmp.Complete || len(s.Data) != 2 || s.ObservedAt.Unix() != 100 {
		t.Fatal(s, err)
	}
	p := s.Data[0]
	if p.Source != bgpSource || p.Index != "192.0.2.2" || p.RemoteAddress.Address.String() != "192.0.2.2" ||
		p.RemoteAddress.AddressType != 1 || p.LocalAddress.Value.Address.String() != "192.0.2.1" ||
		p.Identifier.Value.String() != "198.51.100.2" || p.RemoteAS.Value != 65535 || p.AdminStatus.Value != snmp.BGPStart ||
		p.State.Value != snmp.BGPEstablished || p.EstablishedTime.Value != time.Hour ||
		p.LastError.Value != (snmp.BGPNotification{Code: 4, Subcode: 1}) {
		t.Fatal(p)
	}
	p = s.Data[1]
	if p.State.Value != snmp.BGPIdle || p.AdminStatus.State != snmp.Absent || p.RemoteAS.State != snmp.Present ||
		p.RemoteAS.Value != 0 || p.LastError.State != snmp.Present || p.LastError.Value != (snmp.BGPNotification{}) {
		t.Fatal(p)
	}
}

func TestBGPCisco(t *testing.T) {
	t.Parallel()
	const v6 = ".2.16.32.1.13.184.0.0.0.0.0.0.0.0.0.0.0.1"
	const v4z = ".3.8.192.0.2.9.0.0.0.7"
	c := bgpClient(t, map[snmp.OID]snmp.Completion{cbgpEntry: snmp.Complete, bgpEntry: snmp.Complete},
		snmp.VarBind{OID: bgpEntry + ".2.192.0.2.1", Value: bgpInteger(1)},
		snmp.VarBind{OID: cbgpEntry + ".3" + v6, Value: bgpInteger(5)},
		snmp.VarBind{OID: cbgpEntry + ".4" + v6, Value: bgpInteger(1)},
		snmp.VarBind{OID: cbgpEntry + ".6" + v6, Value: bgpOctets(netip.MustParseAddr("2001:db8::2").AsSlice()...)},
		snmp.VarBind{OID: cbgpEntry + ".11" + v6, Value: bgpGauge(math.MaxUint32)},
		snmp.VarBind{OID: cbgpEntry + ".12" + v6, Value: bgpIPv4(198, 51, 100, 1)},
		snmp.VarBind{OID: cbgpEntry + ".17" + v6, Value: bgpOctets(6, 3)},
		snmp.VarBind{OID: cbgpEntry + ".19" + v6, Value: bgpGauge(math.MaxUint32)},
		snmp.VarBind{OID: cbgpEntry + ".3" + v4z, Value: bgpInteger(4)},
		snmp.VarBind{OID: cbgpEntry + ".6" + v4z, Value: bgpOctets(192, 0, 2, 8, 0, 0, 0, 3)},
	)
	standard := c.Device().Routing()
	s, err := discoverBGP(t, c).BGPPeers(t.Context())
	if err != nil || s.Completion != snmp.Complete || len(s.Data) != 2 {
		t.Fatal(s, err)
	}
	p := s.Data[0]
	if p.Source != cbgpSource || p.Index != snmp.Index(v6[1:]) || p.RemoteAddress.Address.String() != "2001:db8::1" ||
		p.RemoteAddress.AddressType != 2 || p.LocalAddress.Value.Address.String() != "2001:db8::2" ||
		p.Identifier.Value.String() != "198.51.100.1" || p.RemoteAS.Value != math.MaxUint32 || p.AdminStatus.Value != snmp.BGPStop ||
		p.State.Value != snmp.BGPOpenConfirm || p.EstablishedTime.Value != math.MaxUint32*time.Second ||
		p.LastError.Value != (snmp.BGPNotification{Code: 6, Subcode: 3}) {
		t.Fatal(p)
	}
	p = s.Data[1]
	if p.State.Value != snmp.BGPOpenSent || p.RemoteAddress.AddressType != 3 || p.RemoteAddress.Zone != 7 ||
		p.LocalAddress.Value.Zone != 3 || p.LocalAddress.Value.Address.String() != "192.0.2.8" {
		t.Fatal(p)
	}
	if old, err := standard.BGPPeers(t.Context()); err != nil || len(old.Data) != 1 || old.Data[0].Source != bgpSource {
		t.Fatal(old, err)
	}
}

func TestBGPCiscoFallback(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		state  snmp.Completion
		index  snmp.OID
		want   snmp.Completion
		source snmp.Symbol
		issue  error
	}{
		{"unsupported", snmp.Unsupported, "", snmp.Complete, bgpSource, nil},
		{"empty", snmp.Complete, "", snmp.Complete, bgpSource, nil},
		{"interrupted empty", snmp.Partial, "", snmp.Partial, "", snmp.ErrIncomplete},
		{"interrupted with row", snmp.Partial, "1.4.192.0.2.2", snmp.Partial, cbgpSource, snmp.ErrIncomplete},
		{"not recorded", snmp.Unverified, "", snmp.Unverified, "", snmp.ErrOfflineMiss},
		{"malformed address", snmp.Complete, "2.4.192.0.2.2", snmp.Partial, "", snmp.ErrMalformed},
		{"bad length", snmp.Complete, "1.5.192.0.2.2", snmp.Partial, "", snmp.ErrMalformed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			rows := []snmp.VarBind{{OID: bgpEntry + ".2.192.0.2.1", Value: bgpInteger(6)}}
			if tc.index != "" {
				rows = append(rows, snmp.VarBind{OID: cbgpEntry + ".3." + tc.index, Value: bgpInteger(2)})
			}
			c := bgpClient(t, map[snmp.OID]snmp.Completion{bgpEntry: snmp.Complete, cbgpEntry: snmp.Complete, cbgpEntry + ".3": tc.state}, rows...)
			s, err := discoverBGP(t, c).BGPPeers(t.Context())
			if s.Completion != tc.want || !errors.Is(err, tc.issue) {
				t.Fatal(s, err)
			}
			if tc.source == "" {
				if len(s.Data) != 0 {
					t.Fatal(s)
				}
			} else if len(s.Data) != 1 || s.Data[0].Source != tc.source {
				t.Fatal(s)
			}
		})
	}
}

func TestBGPMalformedCells(t *testing.T) {
	t.Parallel()
	c := bgpClient(t, map[snmp.OID]snmp.Completion{bgpEntry: snmp.Complete},
		snmp.VarBind{OID: bgpEntry + ".2.192.0.2", Value: bgpInteger(1)},
		snmp.VarBind{OID: bgpEntry + ".2.192.0.2.256", Value: bgpInteger(1)},
		snmp.VarBind{OID: bgpEntry + ".2.192.0.2.1", Value: bgpInteger(257)},
		snmp.VarBind{OID: bgpEntry + ".3.192.0.2.1", Value: bgpInteger(3)},
		snmp.VarBind{OID: bgpEntry + ".1.192.0.2.1", Value: bgpOctets(192, 0, 2, 1)},
		snmp.VarBind{OID: bgpEntry + ".9.192.0.2.1", Value: bgpInteger(65536)},
		snmp.VarBind{OID: bgpEntry + ".14.192.0.2.1", Value: bgpOctets(1)},
		snmp.VarBind{OID: bgpEntry + ".16.192.0.2.1", Value: bgpGauge(1 << 32)},
		snmp.VarBind{OID: bgpEntry + ".2.192.0.2.2", Value: bgpInteger(2)},
		snmp.VarBind{OID: bgpEntry + ".9.192.0.2.2", Value: bgpGauge(42)},
	)
	s, err := c.Device().Routing().BGPPeers(t.Context())
	if !errors.Is(err, snmp.ErrMalformed) || !errors.Is(err, snmp.ErrIncomplete) || s.Completion != snmp.Partial || len(s.Data) != 2 {
		t.Fatal(s, err)
	}
	a, b := s.Data[0], s.Data[1]
	if a.State.State != snmp.Invalid || a.AdminStatus.State != snmp.Invalid || a.Identifier.State != snmp.Invalid ||
		a.RemoteAS.State != snmp.Invalid || a.LastError.State != snmp.Invalid || a.EstablishedTime.State != snmp.Invalid ||
		b.State.Value != snmp.BGPConnect || b.RemoteAS.State != snmp.Invalid {
		t.Fatal(a, b)
	}
}

func TestBGPOptionalCoverage(t *testing.T) {
	t.Parallel()
	c := bgpClient(t, map[snmp.OID]snmp.Completion{bgpEntry: snmp.Complete, bgpEntry + ".1": snmp.Unsupported, bgpEntry + ".9": snmp.Partial},
		snmp.VarBind{OID: bgpEntry + ".2.192.0.2.1", Value: bgpInteger(3)},
		snmp.VarBind{OID: bgpEntry + ".2.192.0.2.2", Value: bgpInteger(1)},
		snmp.VarBind{OID: bgpEntry + ".9.192.0.2.1", Value: bgpInteger(100)},
	)
	s, err := c.Device().Routing().BGPPeers(t.Context())
	if !errors.Is(err, snmp.ErrIncomplete) || s.Completion != snmp.Partial || len(s.Data) != 2 ||
		s.Data[0].State.Value != snmp.BGPActive || s.Data[0].RemoteAS.Value != 100 ||
		s.Data[1].RemoteAS.State != snmp.Unknown || s.Data[0].Identifier.State != snmp.Unknown {
		t.Fatal(s, err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if canceled, err := c.Device().Routing().BGPPeers(ctx); !errors.Is(err, context.Canceled) || canceled.Completion == snmp.Complete {
		t.Fatal(canceled, err)
	}
}

func TestBGPStateCoverage(t *testing.T) {
	t.Parallel()
	c := bgpClient(t, map[snmp.OID]snmp.Completion{bgpEntry: snmp.Complete, bgpEntry + ".9": snmp.Unsupported},
		snmp.VarBind{OID: bgpEntry + ".2.192.0.2.1", Value: snmp.Value{Kind: snmp.Missing, BERType: 0x81}},
		snmp.VarBind{OID: bgpEntry + ".2.192.0.2.2", Value: bgpInteger(6)},
	)
	r := c.Device().Routing()
	s, err := r.BGPPeers(t.Context())
	if err != nil || s.Completion != snmp.Complete || len(s.Data) != 1 || s.Data[0].Index != "192.0.2.2" || s.Data[0].RemoteAS.State != snmp.Unknown {
		t.Fatal(s, err)
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	if stale, err := r.BGPPeers(t.Context()); !errors.Is(err, snmp.ErrClosed) || stale.Completion != snmp.Unverified {
		t.Fatal(stale, err)
	}
}

func TestBGPCiscoAddressAndAS(t *testing.T) {
	t.Parallel()
	const idx = ".1.4.192.0.2.1"
	c := bgpClient(t, map[snmp.OID]snmp.Completion{cbgpEntry: snmp.Complete},
		snmp.VarBind{OID: cbgpEntry + ".3" + idx, Value: bgpInteger(6)},
		snmp.VarBind{OID: cbgpEntry + ".3.1.4.192.0.2.2", Value: snmp.Value{Kind: snmp.Missing, BERType: 0x80}},
		snmp.VarBind{OID: cbgpEntry + ".6" + idx, Value: bgpOctets(netip.MustParseAddr("2001:db8::2").AsSlice()...)},
		snmp.VarBind{OID: cbgpEntry + ".11" + idx, Value: bgpInteger(42)},
	)
	s, err := discoverBGP(t, c).BGPPeers(t.Context())
	if !errors.Is(err, snmp.ErrNoSuchObject) || !errors.Is(err, snmp.ErrMalformed) || s.Completion != snmp.Partial ||
		len(s.Data) != 1 || s.Data[0].RemoteAS.State != snmp.Invalid || s.Data[0].LocalAddress.State != snmp.Invalid {
		t.Fatal(s, err)
	}
}

type bgpMixedReader struct {
	snmp.Reader
	walks []snmp.OID
}

func (r *bgpMixedReader) Walk(_ context.Context, root snmp.OID, _ func(snmp.Index, snmp.Value) error) (snmp.Observation, error) {
	r.walks = append(r.walks, root)
	return snmp.Observation{Completion: snmp.Unsupported}, errors.Join(snmp.ErrUnsupported, snmp.ErrRequestTimeout)
}

func TestBGPMixedFailureStopsFallback(t *testing.T) {
	t.Parallel()
	r := &bgpMixedReader{Reader: bgpClient(t, nil).Reader()}
	c, err := snmp.New(r)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	s, err := discoverBGP(t, c).BGPPeers(t.Context())
	if !errors.Is(err, snmp.ErrRequestTimeout) || !errors.Is(err, snmp.ErrIncomplete) || s.Completion != snmp.Partial ||
		len(r.walks) != 1 || r.walks[0] != cbgpEntry+".3" {
		t.Fatal(s, err, r.walks)
	}
}

func TestBGPScope(t *testing.T) {
	t.Parallel()
	scope := snmp.Scope{Kind: snmp.VRFScope, Name: "red"}
	replay, err := snmp.NewReplay([]snmp.VarBind{{OID: bgpEntry + ".2.192.0.2.1", Value: bgpInteger(1)}},
		map[snmp.OID]snmp.Completion{bgpEntry: snmp.Complete}, time.Unix(200, 0))
	if err != nil {
		t.Fatal(err)
	}
	c, err := snmp.New(replay, snmp.WithReplayBindings(map[snmp.Scope]snmp.ScopeBinding{
		scope: {Reader: replay, Version: snmp.Version3, ProtocolContext: "routing-red"},
	}))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	ctx := t.Context()
	err = c.Device().InScope(ctx, scope, func(d *snmp.Device) error {
		s, err := d.Routing().BGPPeers(ctx)
		if err != nil || len(s.Data) != 1 || s.Data[0].Scope != "routing-red" {
			t.Errorf("scoped BGP observation: %v %v", s, err)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
}
