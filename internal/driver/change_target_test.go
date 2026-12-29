package driver

import (
	"errors"
	"testing"

	"github.com/gatework/snmp/internal/change"
)

func TestC1900Target(t *testing.T) {
	const module = "STAND-ALONE-ETHERNET-SWITCH-MIB"
	row := fixtureOID(t, module, "swPortIfIndex", "3")
	other := fixtureOID(t, module, "swPortIfIndex", "4")
	field := fixtureOID(t, module, "swPortFullDuplex", "3")
	for _, scenario := range []string{"apply", "missing", "ambiguous", "partial", "drift", "changed during verification"} {
		t.Run(scenario, func(t *testing.T) {
			c, f := newChangeFixture(t)
			c.profile.Store(&Profile{Driver: "layer2.c1900"})
			f.current[row] = Value{Kind: Integer, Int: 42}
			f.current[field] = Value{Kind: Integer, Int: 2}
			q := change.Request{Action: change.PortDuplex, Interface: 42, Duplex: "full"}
			wrong := q
			wrong.Interface = 3
			if _, err := c.Plan(t.Context(), wrong); !errors.Is(err, change.ErrConflict) {
				t.Fatalf("port 3 incorrectly accepted as ifIndex 3: %v", err)
			}
			p, err := c.Plan(t.Context(), q)
			if err != nil || p.Steps()[0][0].OID != field || f.next == 0 {
				t.Fatalf("mapping resolution: %v", err)
			}
			switch scenario {
			case "missing":
				delete(f.current, row)
			case "ambiguous":
				f.current[other] = f.current[row]
			case "partial":
				f.partial = true
			case "drift":
				f.current[other] = f.current[row]
				f.current[row] = Value{Kind: Integer, Int: 41}
			}
			out, err := c.Execute(t.Context(), p, testApproval(p), verifyFixture)
			if scenario != "apply" && scenario != "changed during verification" {
				if !errors.Is(err, change.ErrConflict) || len(f.sent) != 0 {
					t.Fatalf("unverified target: %v %v", err, f.sent)
				}
				return
			}
			if err != nil || len(f.sent) != 1 || f.sent[0][0].OID != field || out.Steps[0].State != change.Verified {
				t.Fatal(out, err, f.sent)
			}
			if scenario == "changed during verification" {
				f.current[row] = Value{Kind: Integer, Int: 41}
				if _, err := c.Verify(t.Context(), p); !errors.Is(err, change.ErrConflict) {
					t.Fatal("verified the replacement port", err)
				}
			}
		})
	}
}

func TestMAUTarget(t *testing.T) {
	const module = "MAU-MIB"
	first := fixtureOID(t, module, "ifMauIfIndex", "42.1")
	second := fixtureOID(t, module, "ifMauIfIndex", "42.2")
	auto := fixtureOID(t, module, "ifMauAutoNegAdminStatus", "42.2")
	media := fixtureOID(t, module, "ifMauDefaultType", "42.2")
	for _, scenario := range []string{"single", "explicit", "ambiguous", "partial", "inconsistent", "missing", "second step drift"} {
		t.Run(scenario, func(t *testing.T) {
			c, f := newChangeFixture(t)
			c.profile.Store(&Profile{Driver: "layer3.c4000"})
			f.current[second] = Value{Kind: Integer, Int: 42}
			f.current[auto] = Value{Kind: Integer, Int: 1}
			f.current[media] = Value{Kind: ObjectID, OID: "1.3.6.1.2.1.26.4.16"}
			q := change.Request{Action: change.PortDuplex, Interface: 42, Duplex: "half"}
			if scenario != "single" {
				f.current[first] = f.current[second]
			}
			if scenario != "single" && scenario != "ambiguous" {
				q.MAU = 2
			}
			switch scenario {
			case "partial":
				f.partial = true
			case "inconsistent":
				f.current[second] = Value{Kind: Integer, Int: 7}
			case "missing":
				delete(f.current, second)
			case "second step drift":
				f.onSet = func(batch []VarBind) error {
					f.apply(batch)
					delete(f.current, second)
					return nil
				}
			}
			p, err := c.Plan(t.Context(), q)
			if scenario != "single" && scenario != "explicit" && scenario != "second step drift" {
				if err == nil || len(p.Steps()) != 0 || len(f.sent) != 0 {
					t.Fatal("invalid MAU target accepted", p, err)
				}
				return
			}
			if err != nil || len(p.Steps()) != 2 || p.Steps()[0][0].OID != media || p.Steps()[1][0].OID != auto {
				t.Fatal(p, err)
			}
			out, err := c.Execute(t.Context(), p, testApproval(p), verifyFixture)
			if scenario == "second step drift" {
				if !errors.Is(err, change.ErrConflict) || len(f.sent) != 1 || out.Steps[1].State != change.Pending {
					t.Fatal(out, err, f.sent)
				}
				return
			}
			if err != nil || len(f.sent) != 2 || len(out.Readback) != 2 {
				t.Fatal(out, err, f.sent)
			}
		})
	}
}

func TestC1900TargetReassignedBySet(t *testing.T) {
	c, f := newChangeFixture(t)
	c.profile.Store(&Profile{Driver: "layer2.c1900"})
	const module = "STAND-ALONE-ETHERNET-SWITCH-MIB"
	row := fixtureOID(t, module, "swPortIfIndex", "3")
	field := fixtureOID(t, module, "swPortFullDuplex", "3")
	f.current[row] = Value{Kind: Integer, Int: 42}
	f.current[field] = Value{Kind: Integer, Int: 2}
	p, err := c.Plan(t.Context(), change.Request{Action: change.PortDuplex, Interface: 42, Duplex: "full"})
	if err != nil {
		t.Fatal(err)
	}
	f.onSet = func(batch []VarBind) error {
		f.apply(batch)
		f.current[row] = Value{Kind: Integer, Int: 41}
		return nil
	}
	got, err := c.Execute(t.Context(), p, testApproval(p), verifyFixture)
	if !errors.Is(err, change.ErrConflict) || !errors.Is(err, change.ErrUnverified) || len(f.sent) != 1 ||
		got.Steps[0].State != change.Uncertain || len(got.Readback) != 0 || len(got.Steps[0].Readback) != 0 {
		t.Fatalf("confirmed reassigned target: %+v %v", got, err)
	}
	if _, err = c.Verify(t.Context(), p); !errors.Is(err, change.ErrConflict) || !errors.Is(err, change.ErrUnverified) {
		t.Fatal("verification accepted reassigned target", err)
	}
}

func TestMAUTargetReadbackBoundaries(t *testing.T) {
	row := fixtureOID(t, "MAU-MIB", "ifMauIfIndex", "42.2")
	auto := fixtureOID(t, "MAU-MIB", "ifMauAutoNegAdminStatus", "42.2")
	media := fixtureOID(t, "MAU-MIB", "ifMauDefaultType", "42.2")
	before := Value{Kind: ObjectID, OID: "1.3.6.1.2.1.26.4.16"}
	for _, phase := range []string{"after type confirmation", "after negotiation confirmation"} {
		t.Run(phase, func(t *testing.T) {
			c, f := newChangeFixture(t)
			c.profile.Store(&Profile{Driver: "layer3.c4000"})
			f.current[row] = Value{Kind: Integer, Int: 42}
			f.current[auto] = Value{Kind: Integer, Int: 1}
			f.current[media] = before
			p, err := c.Plan(t.Context(), change.Request{Action: change.PortDuplex, Interface: 42, MAU: 2, Duplex: "half"})
			if err != nil {
				t.Fatal(err)
			}
			// Return the expected value and then mutate the independent source
			// before the next phase begins, never during the initial preflight.
			f.afterRead = func(oid OID) {
				switch {
				case phase == "after type confirmation" && len(f.sent) == 1 && oid == media:
					f.current[media] = before
				case phase == "after negotiation confirmation" && len(f.sent) == 2 && oid == auto:
					delete(f.current, row)
				}
			}
			got, err := c.Execute(t.Context(), p, testApproval(p), verifyFixture)
			if !errors.Is(err, change.ErrConflict) || !errors.Is(err, change.ErrUnverified) || got.Steps[0].State != change.Verified {
				t.Fatalf("%+v %v", got, err)
			}
			if phase == "after type confirmation" {
				if len(f.sent) != 1 || got.Steps[1].State != change.Pending || f.current[auto].Int != 1 {
					t.Fatalf("disabled negotiation after type changed: %+v %v", got, err)
				}
			} else if len(f.sent) != 2 || got.Steps[1].State != change.Verified || got.Final != change.Uncertain || !got.NeedsReconciliation || len(got.Readback) > 0 {
				t.Fatalf("verified after final remapping: %+v %v", got, err)
			}
		})
	}
}

func TestMAUTargetPreservedField(t *testing.T) {
	row := fixtureOID(t, "MAU-MIB", "ifMauIfIndex", "42.2")
	auto := fixtureOID(t, "MAU-MIB", "ifMauAutoNegAdminStatus", "42.2")
	media := fixtureOID(t, "MAU-MIB", "ifMauDefaultType", "42.2")
	full := Value{Kind: ObjectID, OID: "1.3.6.1.2.1.26.4.16"}
	half := Value{Kind: ObjectID, OID: "1.3.6.1.2.1.26.4.15"}
	for _, tc := range []struct {
		name                            string
		target, guard                   OID
		initialType, initialMode, drift Value
	}{
		{"type satisfied", auto, media, half, Value{Kind: Integer, Int: 1}, full},
		{"negotiation disabled", media, auto, full, Value{Kind: Integer, Int: 2}, Value{Kind: Integer, Int: 1}},
	} {
		for _, phase := range []string{"stable", "before", "after"} {
			t.Run(tc.name+"/"+phase, func(t *testing.T) {
				c, f := newChangeFixture(t)
				c.profile.Store(&Profile{Driver: "layer3.c4000"})
				f.current[row] = Value{Kind: Integer, Int: 42}
				f.current[auto] = tc.initialMode
				f.current[media] = tc.initialType
				p, err := c.Plan(t.Context(), change.Request{Action: change.PortDuplex, Interface: 42, MAU: 2, Duplex: "half"})
				if err != nil || len(p.Steps()) != 1 || p.Steps()[0][0].OID != tc.target || len(p.Effects()) != 1 || p.Effects()[0].OID != tc.guard {
					t.Fatalf("plan %+v %v", p, err)
				}
				raw, err := p.MarshalJSON()
				if err != nil {
					t.Fatal(err)
				}
				p, err = change.ParsePlan(raw)
				if err != nil {
					t.Fatal(err)
				}
				reads := 0
				f.afterRead = func(oid OID) {
					if oid == tc.target {
						reads++
						if phase == "before" && reads == 2 {
							f.current[tc.guard] = tc.drift
						}
					}
				}
				f.onSet = func(batch []VarBind) error {
					f.apply(batch)
					if phase == "after" {
						f.current[tc.guard] = tc.drift
					}
					return nil
				}
				got, err := c.Execute(t.Context(), p, testApproval(p), verifyFixture)
				switch phase {
				case "stable":
					if err != nil || len(f.sent) != 1 || len(got.Readback) != 2 || got.Steps[0].State != change.Verified {
						t.Fatal(got, err)
					}
				case "before":
					if !errors.Is(err, change.ErrConflict) || len(f.sent) > 0 || got.Steps[0].State != change.Pending {
						t.Fatal(got, err)
					}
				case "after":
					if !errors.Is(err, change.ErrUnverified) || len(f.sent) != 1 || got.Steps[0].State != change.Uncertain {
						t.Fatal(got, err)
					}
					if _, err = c.Verify(t.Context(), p); !errors.Is(err, change.ErrUnverified) {
						t.Fatal(err)
					}
				}
			})
		}
	}
}
