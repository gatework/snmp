package driver

import (
	"encoding/json"
	"errors"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gatework/snmp/internal/schema"
)

type environmentFixture struct {
	Class    string
	Inputs   map[string]map[Index]*string
	Expected map[string]*string
}

func fixtureEnvValue(t *testing.T, b Binding, p *string) Value {
	t.Helper()
	if p == nil {
		return Value{Kind: Missing}
	}
	if n, ok := b.Enums[*p]; ok {
		return Value{Kind: Integer, Int: n}
	}
	switch b.Type {
	case "OBJECTID":
		return Value{Kind: ObjectID, OID: OID(*p)}
	case "OCTETSTR":
		return Value{Kind: Octets, Bytes: []byte(*p)}
	case "GAUGE", "UNSIGNED32":
		n, err := strconv.ParseUint(*p, 10, 32)
		if err != nil {
			t.Fatal(err)
		}
		return Value{Kind: Unsigned, Uint: n}
	default:
		n, err := strconv.ParseInt(*p, 10, 32)
		if err != nil {
			t.Fatalf("%s %s: %v", b.Symbol, *p, err)
		}
		return Value{Kind: Integer, Int: n}
	}
}

func replayEnvironment(t *testing.T, class string, records []VarBind, coverage map[OID]Completion) *Client {
	t.Helper()
	r, err := NewReplay(records, coverage, time.Unix(123, 0))
	if err != nil {
		t.Fatal(err)
	}
	c, err := New(r)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	c.profile.Store(&Profile{Driver: class})
	return c
}

func (f environmentFixture) client(t *testing.T) *Client {
	t.Helper()
	var records []VarBind
	coverage := make(map[OID]Completion)
	class := f.Class
	var dir schema.Catalog
	for key, rows := range f.Inputs {
		b, ok := Lookup(class, key)
		if !ok || !b.Readable() {
			t.Fatalf("missing binding %s::%s", class, key)
		}
		root, err := dir.Resolve(Symbol(b.Symbol))
		if err != nil {
			t.Fatal(b.Symbol, err)
		}
		if b.Column {
			coverage[root] = Complete
		}
		for idx, text := range rows {
			oid := root
			if idx != "" {
				oid += "." + OID(idx)
			} else if strings.HasPrefix(b.OID, string(root)+".") {
				oid = OID(b.OID)
			}
			records = append(records, VarBind{OID: oid, Value: fixtureEnvValue(t, b, text)})
		}
	}
	return replayEnvironment(t, class, records, coverage)
}

func TestRecordedEnvironment(t *testing.T) {
	b, err := os.ReadFile("../../testdata/environment.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixtures []environmentFixture
	if err = json.Unmarshal(b, &fixtures); err != nil {
		t.Fatal(err)
	}
	for _, f := range fixtures {
		t.Run(f.Class, func(t *testing.T) {
			c := f.client(t)
			f.verifyNative(t, c)
		})
	}
}

func (f environmentFixture) verifyNative(t *testing.T, c *Client) {
	t.Helper()
	got, e := c.Environment(t.Context())
	if f.Class == "layer3.dell" && len(f.Expected) == 1 {
		if !errors.Is(e, ErrOfflineMiss) || got.Completion != Partial || got.Data.Fan.Value != "fanTray_3: down" {
			t.Errorf("OS10 partial inventory %+v, %v", got, e)
		}
		return
	}
	if e != nil || got.Completion != Complete || len(got.Data.Readings) == 0 || !got.ObservedAt.Equal(time.Unix(123, 0)) {
		t.Errorf("native observation %+v: %v", got, e)
		return
	}
	fields := map[string]Field[string]{
		"fan": got.Data.Fan, "ps1_status": got.Data.PowerSupplies[0].Status, "ps2_status": got.Data.PowerSupplies[1].Status,
		"ps1_type": got.Data.PowerSupplies[0].Type, "ps2_type": got.Data.PowerSupplies[1].Type,
	}
	// The frozen Perl fixture ranks indices 10 and 2 lexically. Our
	// projection ranks the same physical supplies by numeric OID order.
	if f.Class == "layer3.dell" {
		f.Expected["ps1_status"], f.Expected["ps2_status"] = new("normal"), new("critical")
		f.Expected["ps1_type"], f.Expected["ps2_type"] = new("ac"), new("dc")
	}
	for k, want := range f.Expected {
		cell := fields[k]
		if want != nil && (cell.State != Present || cell.Value != *want) {
			t.Errorf("native %s got %+v, want %q", k, cell, *want)
		}
	}
}

func TestEnvironmentUnavailable(t *testing.T) {
	for _, class := range []string{"standard", "layer3.maipu"} {
		c := replayEnvironment(t, class, nil, nil)
		out, err := c.Environment(t.Context())
		if !errors.Is(err, ErrUnsupported) || out.Completion != Unsupported {
			t.Fatalf("%s probed unknown columns: %+v, %v", class, out, err)
		}
	}
}

func TestEnvironmentFanPartial(t *testing.T) {
	const fan = OID("1.3.6.1.4.1.2011.5.25.31.1.1.10.1.7")
	c := replayEnvironment(t, "layer3.huawei", []VarBind{{OID: fan + ".1.2", Value: Value{Kind: Integer, Int: 1}}}, map[OID]Completion{fan: Partial})
	got, err := c.Environment(t.Context())
	if !errors.Is(err, ErrIncomplete) || got.Completion != Partial || got.Data.Fan.State == Present {
		t.Fatalf("incomplete fan walk %+v, %v", got, err)
	}
}

func TestEnvironmentSourceCoverage(t *testing.T) {
	t.Parallel()
	const root OID = "1.3.6.1.4.1.6141.2.60.11.1.1.3.1.1"
	for _, tc := range []struct {
		coverage Completion
		want     State
		status   Completion
		err      error
	}{
		{Complete, Absent, Complete, nil},
		{Partial, Unknown, Partial, ErrIncomplete},
		{Unverified, Unknown, Partial, ErrOfflineMiss},
		{Unsupported, Unknown, Complete, nil},
	} {
		c := replayEnvironment(t, "layer3.ciena", []VarBind{
			{OID: root + ".2.1", Value: Value{Kind: Integer, Int: 1, BERType: 2}},
			{OID: root + ".3.2", Value: Value{Kind: Integer, Int: 2, BERType: 2}},
		}, map[OID]Completion{"1.3.6.1.4.1.6141": Complete, root + ".2": tc.coverage})
		s, err := c.Environment(t.Context())
		ps := s.Data.PowerSupplies
		if !errors.Is(err, tc.err) || s.Completion != tc.status || ps[1].Status.State != tc.want || ps[1].Type.Value != "dc" ||
			tc.coverage != Unsupported && ps[0].Status.Value != "online" || tc.coverage == Unsupported && ps[0].Status.State != Unknown {
			t.Fatal(tc, s, err)
		}
	}
	c := replayEnvironment(t, "layer3.ciena", []VarBind{
		{OID: root + ".2.1", Value: Value{Kind: Integer, Int: 2}},
		{OID: root + ".2.2", Value: Value{Kind: Integer, Int: 20, BERType: 2}},
	}, map[OID]Completion{"1.3.6.1.4.1.6141": Complete})
	s, err := c.Environment(t.Context())
	if !errors.Is(err, ErrMalformed) || s.Completion != Partial || s.Data.PowerSupplies[0].Status.Value != "offline" || s.Data.PowerSupplies[1].Status.State != Invalid {
		t.Fatal(s, err)
	}
}

func TestEnvironmentDellSupplyKeys(t *testing.T) {
	t.Parallel()
	const radlan OID = "1.3.6.1.4.1.89.83.1.2.1"
	const os10 OID = "1.3.6.1.4.1.674.11000.5000.100.4.1.2.1.1"
	rows := []VarBind{
		{OID: radlan + ".3.2", Value: Value{Kind: Integer, Int: 1}},
		{OID: radlan + ".3.10", Value: Value{Kind: Integer, Int: 3}},
		{OID: radlan + ".4.10", Value: Value{Kind: Integer, Int: 3}},
		{OID: os10 + ".4.2", Value: Value{Kind: Integer, Int: 2}},
		{OID: os10 + ".5.2", Value: Value{Kind: Integer, Int: 2}},
	}
	for _, tc := range []struct {
		coverage                Completion
		firstState, secondState string
		firstKind, secondKind   Field[string]
	}{
		{Complete, "normal", "critical", Field[string]{State: Absent}, Field[string]{State: Present, Value: "dc"}},
		{Unsupported, "down", "", Field[string]{State: Present, Value: "ac"}, Field[string]{State: Absent}},
	} {
		c := replayEnvironment(t, "layer3.dell", rows, map[OID]Completion{"1.3.6.1.4.1": Complete, radlan: tc.coverage})
		s, err := c.Environment(t.Context())
		ps := s.Data.PowerSupplies
		if err != nil || s.Completion != Complete || ps[0].Status.Value != tc.firstState || ps[1].Status.Value != tc.secondState ||
			ps[0].Type != tc.firstKind || ps[1].Type != tc.secondKind {
			t.Fatal(s, err)
		}
	}
	// A sparse or interrupted type column cannot authorize borrowing the
	// type from OS10, even if the two devices reuse a numeric index.
	c := replayEnvironment(t, "layer3.dell", rows, map[OID]Completion{"1.3.6.1.4.1": Complete, radlan + ".4": Partial})
	s, err := c.Environment(t.Context())
	ps := s.Data.PowerSupplies
	if !errors.Is(err, ErrIncomplete) || s.Completion != Partial || ps[0].Type.State != Unknown || ps[1].Type.Value != "dc" || len(s.Data.Readings) != 3 {
		t.Fatal(s, err)
	}
}
