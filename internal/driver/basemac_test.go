package driver

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"os"
	"strings"
	"testing"
)

type baseFixture struct {
	Owner    string
	Inputs   map[string]any
	Expected *string
}

func baseWire(t *testing.T, key string, input any) Value {
	t.Helper()
	switch v := input.(type) {
	case nil:
		return Value{Kind: Missing}
	case float64:
		return Value{Kind: Integer, Int: int64(v)}
	case string:
		if key == "id" {
			return Value{Kind: ObjectID, OID: OID(v)}
		}
		if octets, ok := strings.CutPrefix(v, "hex:"); ok {
			b, err := hex.DecodeString(octets)
			if err != nil {
				t.Fatal(err)
			}
			return Value{Kind: Octets, Bytes: b}
		}
		return capText(v)
	default:
		t.Fatalf("unknown fixture input %T", v)
		return Value{}
	}
}

func (f baseFixture) client(t *testing.T) *Client {
	t.Helper()
	replay := newLinkFixture(f.Owner)
	for key, v := range f.Inputs {
		rows, table := v.(map[string]any)
		if !table {
			replay.put(t, key, "", baseWire(t, key, v))
			continue
		}
		if len(rows) == 0 {
			replay.put(t, key, "-", Value{})
		}
		for idx, raw := range rows {
			replay.put(t, key, Index(idx), baseWire(t, key, raw))
		}
	}
	return replay.client(t)
}

func TestRecordedBaseMAC(t *testing.T) {
	data, err := os.ReadFile("../../testdata/basemac.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixtures []baseFixture
	if err = json.Unmarshal(data, &fixtures); err != nil {
		t.Fatal(err)
	}
	owners := map[string]bool{}
	for _, f := range fixtures {
		owners[f.Owner] = true
		t.Run(f.Owner, func(t *testing.T) {
			c := f.client(t)
			m, err := c.BaseMAC(t.Context())
			if f.Expected == nil {
				if m.Data.State != Absent || m.Completion != Complete || err != nil {
					t.Fatalf("expected absent, %+v %v", m, err)
				}
				return
			}
			want := *f.Expected
			mac, e := net.ParseMAC(want)
			if e != nil {
				if m.Data.State != Invalid || !errors.Is(err, ErrMalformed) || m.Completion != Partial {
					t.Fatalf("accepted non-MAC chassis ID %+v %v", m, err)
				}
			} else if err != nil || m.Completion != Complete || m.Data.State != Present || m.Data.Value.String() != mac.String() {
				t.Fatalf("base MAC %+v, %v want %s", m, err, want)
			}
		})
	}
	if len(owners) != 15 {
		t.Fatal("owner count", len(owners))
	}
}

func TestBaseMACFallbackBoundaries(t *testing.T) {
	const wire = "hex:02fa01020304"
	c := baseFixture{Owner: "layer3.dell", Inputs: map[string]any{"mac": wire}}.client(t)
	if got, err := c.BaseMAC(t.Context()); !errors.Is(err, ErrOfflineMiss) || got.Completion != Partial || got.Data.State != Unknown {
		t.Fatalf("incomplete bridge observation allowed fallback %+v, %v", got, err)
	}
	c = baseFixture{Owner: "layer2.aerohive"}.client(t)
	if got, err := c.BaseMAC(t.Context()); !errors.Is(err, ErrUnsupported) || got.Completion != Unsupported {
		t.Fatalf("unverified MIB %+v, %v", got, err)
	}
	for _, f := range []baseFixture{
		{Owner: "layer3", Inputs: map[string]any{"mac": wire}},
		{Owner: "layer3.scalance", Inputs: map[string]any{"b_mac": wire}},
		{Owner: "layer2.baystack", Inputs: map[string]any{"sonmp_topo_mac": map[string]any{}, "sonmp_topo_e_mac": map[string]any{"1.0.4.192.0.2.1.1": wire}}},
	} {
		c = f.client(t)
		m, err := c.BaseMAC(t.Context())
		if err != nil || m.Data.State != Present || m.Data.Value.String() != "02:fa:01:02:03:04" {
			t.Errorf("%s %+v, %v", f.Owner, m, err)
		}
	}
}
