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
