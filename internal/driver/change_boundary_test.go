package driver

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/gatework/snmp/internal/change"
	"github.com/gatework/snmp/internal/mib"
)

func TestPlanJSONReplacement(t *testing.T) {
	c, _ := newChangeFixture(t)
	original := testChangePlan(t, c)
	imported := original
	next, err := c.Plan(t.Context(), change.Request{Action: "system.location", Text: ""})
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.MarshalIndent(next, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err = json.Unmarshal(data, &imported); err != nil || imported.Digest() != next.Digest() || imported.Digest() == original.Digest() {
		t.Fatal("new JSON did not replace the previous plan", err)
	}
	alias := imported
	var absent *change.Plan
	if err = absent.UnmarshalJSON(data); !errors.Is(err, change.ErrInvalid) {
		t.Fatal(err)
	}
	if err = imported.UnmarshalJSON(nil); !errors.Is(err, change.ErrInvalid) || imported.Digest() != next.Digest() {
		t.Fatal(err)
	}
	for _, bad := range []string{"null", "{}", `{"plan":null,"sha256":""}`, `{"plan":{},"plan":{}}`, "[]"} {
		if err = json.Unmarshal([]byte(bad), &imported); !errors.Is(err, change.ErrInvalid) || imported.Digest() != alias.Digest() {
			t.Errorf("input %s must fail without replacing the last valid plan: %v", bad, err)
		}
	}
	if err = json.Unmarshal(data, &imported); err != nil || next.Digest() != alias.Digest() {
		t.Fatal(err)
	}
}

func TestPlanChangedDirectBatch(t *testing.T) {
	c, _ := newChangeFixture(t)
	for _, edit := range []func(*change.Document){
		func(p *change.Document) { p.Requests[0].Text = "changed" },
		func(p *change.Document) { p.Steps[0][0].Set.Bytes = []byte("forged") },
		func(p *change.Document) { p.Steps[0][0].After.Bytes = []byte("changed") },
		func(p *change.Document) { p.Steps[0][0].Before = Value{Kind: Missing} },
		func(p *change.Document) { p.Steps[0][0].Set.BERType = 2 },
		func(p *change.Document) { p.Steps[0] = p.Steps[0][:1] },
		func(p *change.Document) { p.Steps = append(p.Steps, p.Steps[0]) },
	} {
		p := testChangePlan(t, c)
		wire := editPlan(t, p, edit)
		if _, err := change.ParsePlan(wire); !errors.Is(err, change.ErrInvalid) {
			t.Error("inconsistent direct batch accepted", err)
		}
	}
}

func TestPlanCanceledInApproval(t *testing.T) {
	c, f := newChangeFixture(t)
	p := testChangePlan(t, c)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	approve := func(context.Context, change.Plan, change.Approval) error { cancel(); return nil }
	_, err := c.Execute(ctx, p, testApproval(p), approve)
	if !errors.Is(err, context.Canceled) || errors.Is(err, change.ErrConflict) || len(f.sent) != 0 {
		t.Fatal("cancellation is not a stale precondition", err, len(f.sent))
	}
}

func TestChangeResultDetached(t *testing.T) {
	c, f := newChangeFixture(t)
	requests := []change.Request{{Action: "system.name", Text: "first"}}
	p, e := c.Plan(t.Context(), requests...)
	if e != nil {
		t.Fatal(e)
	}
	requests[0].Text = "overwritten"
	result, e := c.Execute(t.Context(), p, testApproval(p), verifyFixture)
	if e != nil || len(f.sent) != 1 || string(f.sent[0][0].Value.Bytes) != "first" {
		t.Fatal(e)
	}
	result.Readback[0].Expected.Bytes[0] = '?'
	result.Readback[0].Actual.Bytes[0] = '?'
	result.Readback[0].Matched = false
	step := result.Steps[0].Readback[0]
	if !step.Matched || string(step.Expected.Bytes) != "first" || string(step.Actual.Bytes) != "first" {
		t.Fatal("final readback aliases step history")
	}
}

func TestPlanBindsIdentityBeforeApproval(t *testing.T) {
	c, f := newChangeFixture(t)
	c.DeviceID, c.CatalogVersion = "asset-42", "reviewed-1"
	p := testChangePlan(t, c)
	if p.Version() != 4 || p.DeviceID() != c.DeviceID || p.DriverID() != "standard" ||
		p.CatalogVersion() != c.CatalogVersion || p.PolicyVersion() == "" {
		t.Fatal("missing plan identity")
	}
	called := false
	approve := func(context.Context, change.Plan, change.Approval) error {
		called = true
		return nil
	}
	for _, edit := range []func(*change.Document){
		func(p *change.Document) { p.Version = 1 },
		func(p *change.Document) { p.Version = 2 },
		func(p *change.Document) { p.Version = 3 },
		func(p *change.Document) { p.DeviceID = "replacement" },
		func(p *change.Document) { p.DriverID = "layer3.arista" },
		func(p *change.Document) { p.CatalogVersion = "revised" },
		func(p *change.Document) { p.PolicyVersion += "-new" },
	} {
		other, err := change.ParsePlan(editPlan(t, p, edit))
		if errors.Is(err, change.ErrInvalid) {
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		if other.Digest() == p.Digest() {
			t.Fatal("identity omitted from the approval digest")
		}
		if _, err := c.Execute(t.Context(), other, testApproval(other), approve); !errors.Is(err, change.ErrConflict) {
			t.Fatal(err)
		}
		if _, err := c.Verify(t.Context(), other); !errors.Is(err, change.ErrConflict) {
			t.Fatal(err)
		}
	}
	if called || len(f.sent) != 0 {
		t.Fatal("a mismatched identity consumed approval or sent SET")
	}
	mutate := func(context.Context, change.Plan, change.Approval) error {
		c.DeviceID = "replacement"
		return nil
	}
	if _, err := c.Execute(t.Context(), p, testApproval(p), mutate); !errors.Is(err, change.ErrConflict) || len(f.sent) != 0 {
		t.Fatal("scope changed during approval", err)
	}
}

func TestOldPlansRequireFreshApproval(t *testing.T) {
	c, _ := newChangeFixture(t)
	p := testChangePlan(t, c)
	if p.DeviceID() == "" || p.DeviceID() != testChangePlan(t, c).DeviceID() {
		t.Fatal("unstable endpoint-derived identity")
	}
	for _, edit := range []func(*change.Document){
		func(p *change.Document) { p.Version = 1 },
		func(p *change.Document) { p.Version = 2 },
		func(p *change.Document) { p.Version = 3 },
		func(p *change.Document) { p.DriverID = "unknown" },
		func(p *change.Document) { p.PolicyVersion = "old" },
		func(p *change.Document) { p.DeviceID = "" },
		func(p *change.Document) { p.CatalogVersion = "" },
	} {
		raw := editPlan(t, p, edit)
		if _, err := change.ParsePlan(raw); !errors.Is(err, change.ErrInvalid) {
			t.Fatal("accepted invalid identity with recomputed digest", err)
		}
	}
}

func editPlan(t *testing.T, p change.Plan, edit func(*change.Document)) []byte {
	t.Helper()
	data, err := p.MarshalJSON()
	if err != nil {
		t.Fatal(err)
	}
	doc, err := change.Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	edit(&doc)
	wire, err := doc.Export()
	if err != nil {
		t.Fatal(err)
	}
	return wire
}

func fixtureOID(t *testing.T, module, leaf, index string) OID {
	t.Helper()
	b, ok := mib.Lookup(module, leaf)
	if !ok {
		t.Fatalf("missing %s::%s", module, leaf)
	}
	return OID(b.OID + "." + index)
}

func TestReadRuleCannotGrantWriteIdentity(t *testing.T) {
	c, f := newChangeFixture(t)
	c.CatalogVersion = mib.Version()
	before := c.changeIdentity()
	const rule = `{"version":1,"rules":[{"id":"read-only","match":{},"providers":{"ports":"layer2.c1900","switching":"layer3.nexus"},"methods":{"system.name":{"sources":[{"symbol":"SNMPv2-MIB::sysLocation"}]}}}]}`
	rules, err := CompileReadRules([]byte(rule), c.Directory)
	if err != nil {
		t.Fatal(err)
	}
	selected, err := rules.Bind(before.DriverID, Identity{}, "")
	if err != nil {
		t.Fatal(err)
	}
	view := c.viewFor(c.Profile(), selected)
	if view.Provider(t.Context(), "ports") != "layer2.c1900" || view.Capabilities().VLAN != vtpVLANName {
		t.Fatal("read provider inactive")
	}
	if view.changeIdentity() != before || c.changeIdentity() != before {
		t.Fatal("changed native identity")
	}
	p := testChangePlan(t, c)
	if p.DriverID() != before.DriverID || p.Steps()[0][0].OID != changeName || p.CatalogVersion() != mib.Version() || len(f.sent) != 0 {
		t.Fatal("read rule affected planning")
	}
}
