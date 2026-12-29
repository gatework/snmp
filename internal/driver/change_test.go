package driver

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"testing"

	"github.com/gatework/snmp/internal/change"
)

type changeFixture struct {
	current   map[OID]Value
	sent      [][]VarBind
	onSet     func([]VarBind) error
	afterRead func(OID)
	partial   bool
	next      int
}

func (f *changeFixture) Read(ctx context.Context, oid OID) (Value, error) {
	if err := ctx.Err(); err != nil {
		return Value{}, err
	}
	if v, ok := f.current[oid]; ok {
		snapshot := v.Clone()
		if f.afterRead != nil {
			f.afterRead(oid)
		}
		return snapshot, nil
	}
	return Value{}, ErrMissing
}

func (f *changeFixture) WalkNext(ctx context.Context, root OID, emit func(Index, Value) error) (Observation, error) {
	f.next++
	return f.Walk(ctx, root, emit)
}

func (f *changeFixture) Walk(ctx context.Context, root OID, emit func(Index, Value) error) (Observation, error) {
	for oid, value := range f.current {
		if err := ctx.Err(); err != nil {
			return Observation{Completion: Partial}, err
		}
		if index, err := oid.IndexUnder(root); err == nil {
			if err = emit(index, value.Clone()); err != nil {
				return Observation{Completion: Partial}, err
			}
		}
	}
	if f.partial {
		return Observation{Completion: Partial}, nil
	}
	return Observation{Completion: Complete}, nil
}

func (f *changeFixture) Set(ctx context.Context, batch []VarBind) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	f.sent = append(f.sent, batch)
	if f.onSet != nil {
		return f.onSet(batch)
	}
	f.apply(batch)
	return nil
}

func (f *changeFixture) apply(batch []VarBind) {
	for _, item := range batch {
		f.current[item.OID] = item.Value.Clone()
	}
}

const changeName OID = "1.3.6.1.2.1.1.5.0"
const changeObject OID = "1.3.6.1.2.1.1.2.0"
const changeLocation OID = "1.3.6.1.2.1.1.6.0"

func newChangeFixture(t *testing.T) (*Client, *changeFixture) {
	t.Helper()
	f := &changeFixture{current: map[OID]Value{
		changeObject:   {Kind: ObjectID, OID: "1.3.6.1.4.1.2272"},
		changeName:     {Kind: Octets, Bytes: []byte("old")},
		changeLocation: {Kind: Octets, Bytes: []byte("lab")},
	}}
	c, err := New(f)
	if err != nil {
		t.Fatal(err)
	}
	c.writer = f
	c.target = "switch.example:161"
	c.scope = "blue"
	t.Cleanup(func() { c.Close() })
	return c, f
}

func testChangePlan(t *testing.T, c *Client) change.Plan {
	t.Helper()
	plan, err := c.Plan(t.Context(), change.Request{Action: "system.name", Text: "new"}, change.Request{Action: "system.location", Text: "rack 2"})
	if err != nil {
		t.Fatal(err)
	}
	return plan
}

func testApproval(p change.Plan) change.Approval {
	return change.Approval{Digest: p.Digest(), Reference: "fixture-1"}
}

func verifyFixture(_ context.Context, p change.Plan, a change.Approval) error {
	if a != testApproval(p) {
		return change.ErrApproval
	}
	return nil
}

func TestPlan_ExportAndExecute(t *testing.T) {
	c, f := newChangeFixture(t)
	p := testChangePlan(t, c)
	raw, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if len(f.sent) != 0 || p.DriverID() != "standard" || p.Target() != c.target || p.Scope() != c.scope {
		t.Fatal("invalid plan header or side effect")
	}
	if len(p.Digest()) != 64 || p.Digest() == testChangePlan(t, c).Digest() {
		t.Fatal("expected unique approval identifiers")
	}
	imported, err := change.ParsePlan(raw)
	if err != nil || imported.Digest() != p.Digest() {
		t.Fatal(err)
	}
	steps := imported.Steps()
	steps[0][0].Set.Bytes[0] = 'x'
	steps[0][1].Before.Bytes[0] = 'x'
	imported.Requests()[0].Text = "other"
	if !reflect.DeepEqual(imported.Steps(), p.Steps()) || imported.Digest() != p.Digest() {
		t.Fatal("plan contents escaped")
	}
	a := testApproval(p)
	if _, err = c.Verify(t.Context(), imported); !errors.Is(err, change.ErrUnverified) {
		t.Fatal(err)
	}
	result, err := c.Execute(t.Context(), imported, a, verifyFixture)
	if err != nil || len(f.sent) != 1 || len(f.sent[0]) != 2 || len(result.Readback) != 2 || result.Steps[0].State != change.Verified {
		t.Fatal(result, err)
	}
	if string(f.current[changeName].Bytes) != "new" || string(f.current[changeLocation].Bytes) != "rack 2" {
		t.Fatal(f.current)
	}
	result, err = c.Verify(t.Context(), imported)
	if err != nil || len(f.sent) != 1 || len(result.Readback) != 2 || !result.Readback[0].Matched {
		t.Fatal(result, err)
	}
	if _, err = c.Execute(t.Context(), imported, a, verifyFixture); !errors.Is(err, change.ErrConflict) || len(f.sent) != 1 {
		t.Fatal("stale replay", err)
	}
}

func TestParsePlan_RejectAmbiguousOrForged(t *testing.T) {
	c, f := newChangeFixture(t)
	p := testChangePlan(t, c)
	raw, err := p.MarshalJSON()
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range [][]byte{
		append(bytes.Clone(raw), 'x'),
		bytes.Replace(raw, []byte(`"version":4`), []byte(`"version":4,"version":4`), 1),
		bytes.Replace(raw, []byte(`"version":4`), []byte(`"version":4,"unknown":false`), 1),
		bytes.Replace(raw, []byte("new"), []byte("modified"), 1),
		bytes.Repeat([]byte{' '}, 1<<20+1),
	} {
		if _, err = change.ParsePlan(bad); !errors.Is(err, change.ErrInvalid) {
			t.Fatal("accepted invalid data", err)
		}
	}
	for _, mutate := range []func(*change.Document){
		func(p *change.Document) { p.Steps[0][0].OID = "1.2.3" },
		func(p *change.Document) { p.Version = 1 },
		func(p *change.Document) { p.Version = 2 },
		func(p *change.Document) { p.Version = 3 },
		func(p *change.Document) { p.Requests[0].Action = "1.2.3" },
		func(p *change.Document) { p.Steps[0][0].Key = "config_password" },
		func(p *change.Document) { p.Steps[0][0].Index = "1.2.3" },
	} {
		wire := editPlan(t, p, mutate)
		if _, e := change.ParsePlan(wire); e == nil {
			t.Fatal("accepted invalid recomputed document")
		}
	}
	// A structurally valid but stale observation requires a live recheck.
	wire := editPlan(t, p, func(d *change.Document) { d.Steps[0][0].Before.Bytes = []byte("forged") })
	forged, err := change.ParsePlan(wire)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = c.Execute(t.Context(), forged, testApproval(forged), verifyFixture); !errors.Is(err, change.ErrConflict) || len(f.sent) != 0 {
		t.Fatal(err)
	}
}

func TestExecute_RequiresApprovalAndMatchingScope(t *testing.T) {
	c, f := newChangeFixture(t)
	p := testChangePlan(t, c)
	a := testApproval(p)
	for _, tc := range []struct {
		approval change.Approval
		verify   change.ApprovalVerifier
	}{
		{a, nil}, {change.Approval{}, verifyFixture}, {change.Approval{Digest: "other", Reference: a.Reference}, verifyFixture},
		{change.Approval{Digest: a.Digest}, verifyFixture}, {change.Approval{Digest: a.Digest, Reference: "unknown"}, verifyFixture},
	} {
		if _, err := c.Execute(t.Context(), p, tc.approval, tc.verify); !errors.Is(err, change.ErrApproval) {
			t.Fatal(err)
		}
	}
	for _, modify := range []func(*Client){
		func(c *Client) { c.target = "different:161" },
		func(c *Client) { c.scope = "green" },
		func(c *Client) { c.profile.Store(&Profile{Driver: "layer3.arista"}) },
	} {
		other, _ := newChangeFixture(t)
		other.writer = f
		modify(other)
		if _, err := other.Execute(t.Context(), p, a, verifyFixture); !errors.Is(err, change.ErrConflict) {
			t.Fatal(err)
		}
		if _, err := other.Verify(t.Context(), p); !errors.Is(err, change.ErrConflict) {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := c.Execute(ctx, p, a, verifyFixture); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	c.writer = nil
	if _, err := c.Execute(t.Context(), p, a, verifyFixture); !errors.Is(err, ErrUnsupported) {
		t.Fatal(err)
	}
	c.writer = f
	c.Close()
	if _, err := c.Execute(t.Context(), p, a, verifyFixture); !errors.Is(err, ErrClosed) {
		t.Fatal(err)
	}
	if len(f.sent) != 0 {
		t.Fatal("unexpected SET")
	}
}

func TestExecute_UncertainAndTimeout(t *testing.T) {
	for _, tc := range []struct {
		name     string
		applied  bool
		canceled bool
		want     change.State
	}{
		{"reply lost", true, false, change.Verified},
		{"no confirmation", false, false, change.Uncertain},
		{"context canceled", true, true, change.Uncertain},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, f := newChangeFixture(t)
			p := testChangePlan(t, c)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			f.onSet = func(batch []VarBind) error {
				if tc.applied {
					f.apply(batch)
				}
				if tc.canceled {
					cancel()
				}
				return context.DeadlineExceeded
			}
			out, err := c.Execute(ctx, p, testApproval(p), verifyFixture)
			if !errors.Is(err, context.DeadlineExceeded) || out.Steps[0].State != tc.want || len(f.sent) != 1 {
				t.Fatal(out, err)
			}
			if errors.Is(err, change.ErrUnverified) != (tc.want == change.Uncertain) {
				t.Fatal(err)
			}
			_, err = c.Verify(t.Context(), p)
			if (err == nil) != tc.applied || len(f.sent) != 1 {
				t.Fatal(err)
			}
		})
	}
}

func TestExecute_MultipleStagesAndDrift(t *testing.T) {
	for _, behavior := range []string{"normal", "mutated", "timeout", "already satisfied"} {
		t.Run(behavior, func(t *testing.T) {
			c, f := newChangeFixture(t)
			c.profile.Store(&Profile{Driver: "layer3.passport"})
			first := fixtureOID(t, "RAPID-CITY", "rcPortAutoNegotiate", "7")
			second := fixtureOID(t, "RAPID-CITY", "rcPortAdminSpeed", "7")
			f.current[first] = Value{Kind: Integer, Int: 1}
			f.current[second] = Value{Kind: Integer, Int: 4}
			p, err := c.Plan(t.Context(), change.Request{Action: "port.speed", Interface: 7, Mbps: 100})
			if err != nil {
				t.Fatal(err)
			}
			f.onSet = func(batch []VarBind) error {
				f.apply(batch)
				if batch[0].OID == first {
					switch behavior {
					case "mutated":
						f.current[second] = Value{Kind: Integer, Int: 7}
					case "timeout":
						return context.DeadlineExceeded
					case "already satisfied":
						f.current[second] = Value{Kind: Integer, Int: 2}
					}
				}
				return nil
			}
			out, err := c.Execute(t.Context(), p, testApproval(p), verifyFixture)
			if len(out.Steps) != 2 || out.Steps[0].State != change.Verified {
				t.Fatal(out, err)
			}
			switch behavior {
			case "normal":
				if err != nil || len(f.sent) != 2 || out.Steps[1].State != change.Verified {
					t.Fatal(out, err)
				}
			case "already satisfied":
				if err != nil || len(f.sent) != 1 || out.Steps[1].State != change.Satisfied {
					t.Fatal(out, err)
				}
			case "mutated":
				if !errors.Is(err, change.ErrConflict) || len(f.sent) != 1 || out.Steps[1].State != change.Pending {
					t.Fatal(out, err)
				}
			case "timeout":
				if !errors.Is(err, context.DeadlineExceeded) || len(f.sent) != 1 || out.Steps[1].State != change.Pending {
					t.Fatal(out, err)
				}
			}
		})
	}
}

func FuzzParsePlan(f *testing.F) {
	f.Add([]byte(`{"plan":{},"sha256":""}`))
	f.Add([]byte("null"))
	f.Fuzz(func(t *testing.T, raw []byte) {
		p, err := change.ParsePlan(raw)
		if err != nil {
			return
		}
		data, err := json.Marshal(p)
		if err != nil {
			t.Fatal(err)
		}
		roundtrip, err := change.ParsePlan(data)
		if err != nil || roundtrip.Digest() != p.Digest() {
			t.Fatal(err)
		}
	})
}

func TestPlan_Identity(t *testing.T) {
	c, f := newChangeFixture(t)
	p := testChangePlan(t, c)
	f.current[changeObject] = Value{Kind: ObjectID, OID: "1.3.6.1.4.1.9"}
	if _, err := c.Execute(t.Context(), p, testApproval(p), verifyFixture); !errors.Is(err, change.ErrConflict) || len(f.sent) != 0 {
		t.Fatal(err)
	}
	if _, err := c.Verify(t.Context(), p); !errors.Is(err, change.ErrConflict) {
		t.Fatal(err)
	}
	delete(f.current, changeObject)
	if _, err := c.Plan(t.Context(), p.Requests()...); !errors.Is(err, change.ErrConflict) {
		t.Fatal(err)
	}
}

func TestChangeObservationsIgnoreParentCache(t *testing.T) {
	c, f := newChangeFixture(t)
	p := testChangePlan(t, c)
	ctx := c.operation(t.Context())
	if _, err := c.reader.Read(ctx, changeName); err != nil {
		t.Fatal(err)
	}
	f.current[changeName] = Value{Kind: Octets, Bytes: []byte("other")}
	if _, err := c.Execute(ctx, p, testApproval(p), verifyFixture); !errors.Is(err, change.ErrConflict) || len(f.sent) != 0 {
		t.Fatal("stale cached prerequisite", err)
	}
	q, err := c.Plan(ctx, p.Requests()...)
	if err != nil || string(q.Steps()[0][0].Before.Bytes) != "other" {
		t.Fatal(q.Steps(), err)
	}
	if _, err = c.Execute(ctx, q, testApproval(q), verifyFixture); err != nil {
		t.Fatal(err)
	}
	if _, err = c.Verify(ctx, q); err != nil {
		t.Fatal(err)
	}
}
