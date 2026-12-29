package profile

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/gatework/snmp/internal/identify"
	"github.com/gatework/snmp/internal/model"
	"github.com/gatework/snmp/internal/query"
	"github.com/gatework/snmp/internal/schema"
)

const (
	ether        = "EtherLike-MIB::dot3StatsDuplexStatus"
	stack        = "CISCO-STACK-MIB::portDuplex"
	port         = "CISCO-STACK-MIB::portIfIndex"
	ruleDocument = `{"version":1,"rules":[
		{"id":"ios","extends":["duplex"],"match":{"driver":"layer3.c3550","services":4,
          "objectID":"1.3.6.1.4.1.9","description":"C35"},"modules":["IF-MIB"]},
		{"id":"duplex","providers":{"switching":"layer3.huawei"},"methods":{
			"ports.duplex":{"fallbackOnEmpty":true,"sources":[
				{"symbol":"EtherLike-MIB::dot3StatsDuplexStatus","enum":{"halfDuplex":"half","fullDuplex":"full"}},
				{"symbol":"CISCO-STACK-MIB::portDuplex","indexBy":"CISCO-STACK-MIB::portIfIndex","enum":{"half":"half","full":"full"}}
			]}}},
		{"id":"upgrade","match":{"version":"^15"},"providers":{"switching":"standard"},"methods":{"ports.duplex":{"disabled":true}}}
	]}`
)

func bindView(t *testing.T, doc string, version string) View {
	t.Helper()
	r, err := Compile([]byte(doc), schema.Catalog{}, map[string]Schema{"ports.duplex": {Column: true, Index: "ifIndex", Kind: model.Octets}})
	if err != nil {
		t.Fatal(err)
	}
	v, err := r.Bind("layer3.c3550", identify.Identity{ObjectID: "1.3.6.1.4.1.9.1.2", Description: "C3550", Services: 6}, version)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestBindTemplatesAndIsolate(t *testing.T) {
	v := bindView(t, ruleDocument, "14.2")
	if !slices.Equal(v.Names(), []string{"ports.duplex"}) || !slices.Equal(v.Modules(), []string{"CISCO-STACK-MIB", "EtherLike-MIB", "IF-MIB"}) {
		t.Fatal(v)
	}
	m, ok := v.Lookup("ports.duplex")
	d := m.Describe()
	if !ok || d.Origin != "duplex" || d.Rule != "ios" || d.Disabled || d.Schema.Index != "ifIndex" || d.Schema.Kind != model.Octets {
		t.Fatal(d)
	}
	d.Sources[0].Enum["halfDuplex"] = "wrong"
	v.Modules()[0] = "changed"
	v.Providers()["switching"] = "changed"
	if m.Describe().Sources[0].Enum["halfDuplex"] != "half" || v.Modules()[0] == "changed" || v.Provider("switching", "") != "layer3.huawei" || v.Provider("ports", "base") != "base" {
		t.Fatal("shared state")
	}
	next := bindView(t, ruleDocument, "15.2")
	blocked, ok := next.Lookup("ports.duplex")
	if !ok || !blocked.Describe().Disabled || !errors.Is(blocked.Validate(query.Selection{}), model.ErrUnsupported) || next.Provider("switching", "") != "standard" {
		t.Fatal(next)
	}
	r, err := Compile([]byte(ruleDocument), schema.Catalog{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	other, err := r.Bind("layer3.c3550", identify.Identity{ObjectID: "1.3.6.1.4.1.91", Description: "C3550", Services: 4}, "")
	if err != nil || len(other.Names()) != 0 {
		t.Fatal("partial enterprise match", other, err)
	}
}

func TestRejectRules(t *testing.T) {
	for _, doc := range []string{
		`{"version":2,"rules":[]}`, `{"version":1,"rules":null}`, `{"version":1,"version":1,"rules":[]}`,
		`{"version":1,"rules":[{"id":"a","match":null}]}`, `{"version":1,"rules":[{"id":"a","unknown":0}]}`,
		`{"version":1,"rules":[{"id":"a","extends":["b"]},{"id":"b","extends":["a"]}]}`,
		`{"version":1,"rules":[{"id":"a","extends":["b"]},{"id":"b","match":{}}]}`,
		`{"version":1,"rules":[{"id":"a","providers":{"changes":"standard"}}]}`,
		`{"version":1,"rules":[{"id":"a","providers":{"ports":"untrusted"}}]}`,
		`{"version":1,"rules":[{"id":"a","modules":["UNAVAILABLE"]}]}`,
		`{"version":1,"rules":[{"id":"a","match":{"description":"["}}]}`,
		`{"version":1,"rules":[{"id":"a","methods":{"foo.b":{"sources":[{"symbol":"IF-MIB::ifName","indexBy":"CISCO-STACK-MIB::portIfIndex"}]}}}]}`,
		`{"version":1,"rules":[{"id":"a","methods":{"foo.b":{"sources":[{"symbol":"IF-MIB::ifOperStatus","enum":{"fake":"fake"}}]}}}]}`,
		`{"version":1,"rules":[{"id":"a","methods":{"foo.b":{"sources":[{"symbol":"IF-MIB::ifIndex"}]}}}]}`,
		`{"version":1,"rules":[{"id":"a","methods":{"foo.b":{"sources":[{"algorithm":"not.registered"}]}}}]}`,
		`{"version":1,"rules":[{"id":"a","match":{},"methods":{"foo.b":{"disabled":true}}},{"id":"b","match":{},"methods":{"foo.b":{"disabled":true}}}]}`,
		`{"version":1,"rules":[{"id":"a","match":{},"providers":{"ports":"standard"}},{"id":"b","match":{},"providers":{"ports":"layer3.c3550"}}]}`,
	} {
		if _, err := Compile([]byte(doc), schema.Catalog{}, map[string]Schema{"foo.b": {Kind: model.Octets}}); err == nil {
			t.Errorf("accepted %s", doc)
		}
	}
}

func number(key model.Index, n int64) cells {
	return cells{Completion: model.Complete, Data: map[model.Index]model.Field[model.Value]{key: {State: model.Present, Value: model.Value{Kind: model.Integer, Int: n}}}}
}

func TestDuplexFallback(t *testing.T) {
	m, _ := bindView(t, ruleDocument, "").Lookup("ports.duplex")
	for _, tc := range []struct {
		name    string
		primary cells
		err     error
		want    string
		calls   int
	}{
		{"native half", number("17", 2), nil, "half", 1},
		{"older firmware", cells{Completion: model.Complete}, nil, "full", 3},
		{"unsupported", cells{Completion: model.Unsupported}, model.ErrUnsupported, "full", 3},
		{"not recorded", cells{Completion: model.Unverified}, model.ErrOfflineMiss, "", 1},
		{"mixed error", cells{Completion: model.Unsupported}, errors.Join(model.ErrUnsupported, context.DeadlineExceeded), "", 1},
		{"unmapped state", number("17", 1), nil, "", 1},
		{"partial", cells{Completion: model.Partial, Data: number("17", 2).Data}, model.ErrIncomplete, "", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			rows, err := m.Read(t.Context(), query.Selection{}, func(_ context.Context, s model.Symbol, _ query.Selection) (cells, error) {
				calls++
				switch s {
				case ether:
					return tc.primary, tc.err
				case stack:
					return number("3.4", 2), nil
				case port:
					return number("3.4", 17), nil
				default:
					t.Fatalf("unexpected source %s", s)
					return cells{}, nil
				}
			}, nil)
			if calls != tc.calls || (err == nil) != (tc.want != "") {
				t.Fatalf("calls %d, data %#v, err %v", calls, rows, err)
			}
			if tc.want != "" {
				row := rows.Data[0]
				if row.Index != "17" || row.Raw.Value.Int != 2 || string(row.Value.Value.Bytes) != tc.want || tc.calls > 1 && row.SourceIndex != "3.4" {
					t.Fatal(row)
				}
			}
		})
	}
}

func TestPortSelection(t *testing.T) {
	m, _ := bindView(t, ruleDocument, "").Lookup("ports.duplex")
	for _, s := range []query.Selection{{Prefix: "3"}, {Exact: "4.1"}, {Exact: "0"}, {Exact: "2147483648"}} {
		if err := m.Validate(s); err == nil {
			t.Fatal(s)
		}
	}
	sel := query.Selection{Exact: "15"}
	fetch := func(_ context.Context, s model.Symbol, got query.Selection) (cells, error) {
		if s == ether {
			if got != sel {
				t.Fatal(got)
			}
			return cells{Completion: model.Unsupported}, model.ErrUnsupported
		}
		if got != (query.Selection{}) {
			t.Fatal("vendor table restricted by interface instead of module.port")
		}
		if s == port {
			return number("1.2", 15), nil
		}
		return number("1.2", 1), nil
	}
	rows, err := m.Read(t.Context(), sel, fetch, nil)
	if err != nil || len(rows.Data) != 1 || rows.Data[0].Index != "15" || string(rows.Data[0].Value.Value.Bytes) != "half" {
		t.Fatal(rows, err)
	}
}

func TestMerge(t *testing.T) {
	const doc = `{"version":1,"rules":[{"id":"a","match":{},"methods":{"ports.info":{"merge":true,"sources":[{"symbol":"IF-MIB::ifName"},{"algorithm":"ports.duplex"},{"symbol":"IF-MIB::ifName"}]}}}]}`
	m, _ := bindView(t, doc, "").Lookup("ports.info")
	reads := 0
	out, err := m.Read(t.Context(), query.Selection{}, func(context.Context, model.Symbol, query.Selection) (cells, error) {
		reads++
		return cells{Completion: model.Complete, Data: map[model.Index]model.Field[model.Value]{"4": {State: model.Present, Value: model.Value{Kind: model.Octets, Bytes: []byte("Gi0")}}}}, nil
	}, func(_ context.Context, n string, _ query.Selection) (result, error) {
		if n != "ports.duplex" {
			t.Fatal(n)
		}
		return result{Completion: model.Unverified}, model.ErrOfflineMiss
	})
	if reads != 1 || len(out.Data) != 2 || out.Completion != model.Partial || !errors.Is(err, model.ErrOfflineMiss) {
		t.Fatal(reads, out, err)
	}
	out.Data[0].Value.Value.Bytes[0] = 'x'
	if string(out.Data[0].Raw.Value.Bytes) != "Gi0" || string(out.Data[1].Value.Value.Bytes) != "Gi0" {
		t.Fatal("aliased raw bytes")
	}
}

func TestConstantsAndAmbiguousKeys(t *testing.T) {
	m, _ := bindView(t, ruleDocument, "").Lookup("ports.duplex")
	raw := number("1.1", 0)
	raw.Data["1.1"] = model.Field[model.Value]{State: model.Present, Value: model.Value{Kind: model.Unsigned, Uint: 2}}
	joined := func(_ context.Context, s model.Symbol, _ query.Selection) (cells, error) {
		if s == ether {
			return cells{Completion: model.Unsupported}, model.ErrUnsupported
		}
		if s == port {
			return cells{Completion: model.Complete}, nil
		}
		return raw, nil
	}
	bad, err := m.Read(t.Context(), query.Selection{}, joined, nil)
	if !errors.Is(err, model.ErrIncomplete) || len(bad.Data) != 1 || bad.Data[0].Raw.Value.Uint != 2 || bad.Data[0].Value.State != model.Invalid {
		t.Fatal(bad, err)
	}
	read := func(context.Context, model.Symbol, query.Selection) (cells, error) {
		return cells{Completion: model.Complete, Data: map[model.Index]model.Field[model.Value]{"17": raw.Data["1.1"]}}, nil
	}
	got, err := m.Read(t.Context(), query.Selection{}, read, nil)
	if err != nil || string(got.Data[0].Value.Value.Bytes) != "half" || got.Data[0].Raw.Value.Kind != model.Unsigned {
		t.Fatal(got, err)
	}
}
