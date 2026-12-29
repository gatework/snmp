package driver

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/gosnmp/gosnmp"

	"github.com/gatework/snmp/internal/query"
)

func identityFixture(id OID, descr string, services uint8) []VarBind {
	return []VarBind{
		{OID: "1.3.6.1.2.1.1.1.0", Value: Value{Kind: Octets, Bytes: []byte(descr)}},
		{OID: "1.3.6.1.2.1.1.2.0", Value: Value{Kind: ObjectID, OID: id}},
		{OID: "1.3.6.1.2.1.1.3.0", Value: Value{Kind: Unsigned, Uint: 1}},
		{OID: "1.3.6.1.2.1.1.5.0", Value: Value{Kind: Octets, Bytes: []byte("demo")}},
		{OID: "1.3.6.1.2.1.1.7.0", Value: Value{Kind: Integer, Int: int64(services)}},
	}
}

func observedClient(t *testing.T, records []VarBind, scopes map[OID]Completion) *Client {
	t.Helper()
	r, err := NewReplay(records, scopes, time.Unix(123, 0))
	if err != nil {
		t.Fatal(err)
	}
	c, err := New(r)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if e := c.Close(); e != nil {
			t.Error(e)
		}
	})
	return c
}

func TestDiscoveryEvidence(t *testing.T) {
	for _, x := range readGolden(t).Identities {
		c := observedClient(t, identityFixture(x.ID, x.Description, x.Services), nil)
		if c.Profile().Driver != "standard" {
			t.Fatal("implicit discovery")
		}
		p, err := c.Discover(t.Context(), Evidence{TeltonikaModel: x.Extra, SynologyVersion: x.Extra})
		if err != nil || p.Driver != x.Expected || c.Profile() != p {
			t.Errorf("%+v -> %+v, %v", x, p, err)
		}
	}
}

func TestDiscoveryLifecycle(t *testing.T) {
	var typedNil *Replay
	for _, r := range []Reader{nil, typedNil} {
		if _, err := New(r); !errors.Is(err, ErrMissing) {
			t.Fatal(err)
		}
	}
	c := observedClient(t, identityFixture("1.3.6.1.4.1.25461.999", "Fixture", 6), nil)
	if c.Profile().Driver != "standard" {
		t.Fatal("implicit discovery")
	}
	profile, err := c.Discover(t.Context())
	if err != nil || profile.Driver != "layer3.paloalto" {
		t.Fatal(profile, err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := c.Discover(ctx); !errors.Is(err, context.Canceled) || c.Profile().Driver != "standard" {
		t.Fatal(c.Profile(), err)
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := c.System(t.Context()); !errors.Is(err, ErrClosed) {
		t.Fatal(err)
	}
}

type restartReader struct {
	Reader
	attempts, budgets int
	failure, second   error
}

func (r *restartReader) WithBudget(ctx context.Context) context.Context { r.budgets++; return ctx }
func (r *restartReader) Walk(_ context.Context, _ OID, yield func(Index, Value) error) (Observation, error) {
	r.attempts++
	if err := yield("1", Value{Kind: Integer, Int: 1}); err != nil {
		return Observation{}, err
	}
	return Observation{Completion: Partial}, r.failure
}
func (r *restartReader) WalkNext(_ context.Context, _ OID, yield func(Index, Value) error) (Observation, error) {
	r.attempts++
	if r.second != nil {
		return Observation{Completion: Unsupported}, r.second
	}
	return Observation{Completion: Complete}, yield("2", Value{Kind: Integer, Int: 2})
}
func TestWalkRestart(t *testing.T) {
	for _, tc := range []struct {
		err      error
		attempts int
	}{
		{ErrIncomplete, 2}, {ErrTransport, 2}, {ErrMalformed, 1}, {errors.Join(ErrIncomplete, ErrBudgetExceeded), 1}, {ErrOfflineMiss, 1},
		{errors.Join(ErrTransport, ErrUnsupported), 1}, {errors.Join(ErrIncomplete, ErrOfflineMiss), 1},
	} {
		r := &restartReader{failure: tc.err}
		c, err := New(r)
		if err != nil {
			t.Fatal(err)
		}
		v, err := query.ReadColumn(t.Context(), c.reader, standard, query.Column[uint32]{Symbol: "IF-MIB::ifIndex", Decode: unsigned32})
		if r.attempts != tc.attempts || r.budgets != 1 || len(v.Data) != 1 {
			t.Fatal(tc, r, v, err)
		}
		if tc.attempts == 2 && (err != nil || v.Data["2"].Value != 2 || v.Completion != Complete) {
			t.Fatal(v, err)
		}
		if tc.attempts == 1 && (err == nil || v.Data["1"].Value != 1 || v.Completion != Partial) {
			t.Fatal(v, err)
		}
	}
}

func TestFailedRestartPreservesFirstAttempt(t *testing.T) {
	r := &restartReader{failure: ErrTransport, second: ErrUnsupported}
	c, err := New(r)
	if err != nil {
		t.Fatal(err)
	}
	s, err := query.ReadColumn(t.Context(), c.Reader(), standard, query.Column[uint32]{Symbol: "IF-MIB::ifIndex", Decode: unsigned32})
	if !errors.Is(err, ErrTransport) || !errors.Is(err, ErrUnsupported) || s.Completion != Partial || s.Data["1"].Value != 1 {
		t.Fatal(s, err)
	}
}

func TestProfilePinnedWithinOperation(t *testing.T) {
	c := capClient(t, "layer3.nexus", nil, capRecord{cdpCacheDeviceID, "7.1", capText("peer")})
	ctx := c.operation(t.Context())
	c.profile.Store(nil)
	before, err := c.Neighbors(t.Context())
	if err != nil || len(before.Data) != 0 {
		t.Fatal(before, err)
	}
	for _, call := range []context.Context{ctx, t.Context()} {
		if call != ctx {
			if _, err := c.Discover(call); err != nil {
				t.Fatal(err)
			}
		}
		after, err := c.Neighbors(call)
		if err != nil || len(after.Data) != 1 || after.Data[0].Protocol != CDP {
			t.Fatal(after, err)
		}
	}
}

func TestDiscoveredInventoryPrefersChassis(t *testing.T) {
	records := append(identityFixture("1.3.6.1.4.1.25461.999", "Fixture", 6),
		VarBind{OID: "1.3.6.1.4.1.25461.2.1.2.2.1.0", Value: capText("panPA-Example")},
		VarBind{OID: "1.3.6.1.4.1.25461.2.1.2.1.1.0", Value: capText("11.0")},
		VarBind{OID: "1.3.6.1.4.1.25461.2.1.2.1.3.0", Value: capText("candidate")},
		VarBind{OID: "1.3.6.1.2.1.2.2.1.6.1", Value: capBytes(2, 1, 2, 3, 4, 5)},
		VarBind{OID: "1.3.6.1.2.1.47.1.1.1.1.5.7", Value: capUint(3)},
		VarBind{OID: "1.3.6.1.2.1.47.1.1.1.1.11.7", Value: capText("chassis")})
	scopes := make(map[OID]Completion)
	for _, o := range fixtureObjects() {
		scopes[o.OID] = Complete
	}
	for _, state := range []Completion{Complete, Unsupported, Partial} {
		scopes["1.3.6.1.2.1.47.1.1.1.1.5"] = state
		c := observedClient(t, records, scopes)
		if state == Unsupported {
			before, err := c.Inventory(t.Context())
			if !errors.Is(err, ErrUnsupported) || before.Completion != Unsupported || before.Data.Model.State == Present {
				t.Fatal(before, err)
			}
		}
		if _, err := c.Discover(t.Context()); err != nil {
			t.Fatal(err)
		}
		s, err := c.Inventory(t.Context())
		if s.Data.Model.Value != "PA-Example" || s.Data.SerialCandidate.Value != "candidate" {
			t.Fatal(s, err)
		}
		if state == Partial {
			if !errors.Is(err, ErrIncomplete) || s.Completion != Partial || s.Data.Serial.State == Present {
				t.Fatal(s, err)
			}
			continue
		}
		want := "chassis"
		if state == Unsupported {
			want = "candidate"
		}
		if err != nil || s.Data.Serial.Value != want {
			t.Fatal(s, err)
		}
		if s.Data.Version.State != Present || s.Data.Version.Value != "11.0" {
			t.Fatal(s.Data.Version)
		}
	}
}

func TestWrapRetainsScope(t *testing.T) {
	conn, remote := net.Pipe()
	defer conn.Close()
	defer remote.Close()
	session := &gosnmp.GoSNMP{Conn: conn, Timeout: time.Second, Version: gosnmp.Version3,
		SecurityModel: gosnmp.UserSecurityModel, SecurityParameters: &gosnmp.UsmSecurityParameters{UserName: "fixture"},
		ContextName: "blue"}
	c, err := Wrap(session, 10)
	if err != nil {
		t.Fatal(err)
	}
	if c.scope != "blue" || c.writer != nil || c.target != "" {
		t.Fatal("wrong borrowed session attributes")
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
		t.Fatal(err)
	}
}

func TestReaderHonorsActiveProfile(t *testing.T) {
	r := &restartReader{failure: ErrTransport}
	c, err := New(r)
	if err != nil {
		t.Fatal(err)
	}
	view := c.Reader()
	spec := query.Column[uint32]{Symbol: "IF-MIB::ifIndex", Decode: unsigned32}
	s, err := query.ReadColumn(t.Context(), view, standard, spec)
	if err != nil || r.attempts != 2 || r.budgets != 1 || s.Data["2"].Value != 2 {
		t.Fatal(s, r, err)
	}
	c.profile.Store(&Profile{Driver: "layer2.c1900"})
	s, err = query.ReadColumn(t.Context(), view, standard, spec)
	if err != nil || r.attempts != 3 || r.budgets != 2 || s.Data["2"].Value != 2 {
		t.Fatal(s, r, err)
	}
	_, err = view.Walk(t.Context(), "1.3.6.1.2.1.2.2.1.1", func(k Index, _ Value) error {
		if k != "2" {
			t.Fatal(k)
		}
		return nil
	})
	if err != nil || r.attempts != 4 {
		t.Fatal(r, err)
	}
}
