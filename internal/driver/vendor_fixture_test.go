package driver

import (
	"net"
	"strings"
	"testing"
)

type componentFixture struct {
	Class    string
	Columns  map[string]any
	Expected map[string]map[Index]string
}

func componentClient(t *testing.T, tc componentFixture, partial ...string) *Client {
	t.Helper()
	class := tc.Class
	coverage := make(map[OID]Completion)
	for _, k := range Fields(class) {
		if b, ok := Lookup(class, k); ok && b.Readable() && b.Column {
			coverage[OID(b.OID)] = Complete
		}
	}
	for _, key := range partial {
		b, ok := Lookup(class, key)
		if !ok {
			t.Fatal(key)
		}
		coverage[OID(b.OID)] = Partial
	}
	var rows []VarBind
	for key, value := range tc.Columns {
		b, ok := Lookup(class, key)
		if !ok || !b.Readable() {
			t.Fatalf("unavailable field %s.%s %+v", class, key, b)
		}
		oid := OID(b.OID)
		if !b.Column {
			rows = append(rows, VarBind{OID: oid, Value: componentWireValue(t, b, value)})
			continue
		}
		entries, ok := value.(map[string]any)
		if !ok {
			t.Fatalf("%s.%s value %v", class, key, value)
		}
		for suffix, raw := range entries {
			rows = append(rows, VarBind{OID: oid + "." + OID(suffix), Value: componentWireValue(t, b, raw)})
		}
	}
	c := observedClient(t, rows, coverage)
	c.profile.Store(&Profile{Driver: class})
	return c
}

func componentWireValue(t *testing.T, b Binding, x any) Value {
	t.Helper()
	if s, ok := x.(string); ok {
		if b.Key == "id" && strings.HasPrefix(s, ".") {
			return Value{Kind: ObjectID, OID: OID(strings.TrimPrefix(s, "."))}
		}
		if n, ok := b.Enums[s]; ok {
			return Value{Kind: Integer, Int: n}
		}
		if b.Type == "IPADDR" {
			if ip := net.ParseIP(s).To4(); ip != nil {
				return Value{Kind: Address, Bytes: ip}
			}
		}
		if b.Key == "i_speed" {
			switch s {
			case "100 Mbps":
				return capUint(100_000_000)
			case "1.0 Gbps":
				return capUint(1_000_000_000)
			}
		}
		if b.Key == "kemp_vs_ip" {
			ip := net.ParseIP(s)
			if ip.To4() != nil {
				ip = ip.To4()
			}
			return capBytes(ip...)
		}
		if b.Key == "nsIpArpMac" || b.Key == "i_mac" {
			if mac, e := net.ParseMAC(s); e == nil {
				return capBytes(mac...)
			}
		}
	}
	return componentValue(t, x)
}

func componentValue(t *testing.T, x any) Value {
	t.Helper()
	switch v := x.(type) {
	case string:
		return capText(v)
	case float64:
		return Value{Kind: Integer, Int: int64(v)}
	case Value:
		return v
	default:
		t.Fatalf("unexpected fixture value %T", x)
		return Value{}
	}
}
func vendorPortsClient(t *testing.T, class string, status map[Symbol]Completion, records ...capRecord) *Client {
	t.Helper()

	coverage := make(map[OID]Completion)
	for _, key := range Fields(class) {
		if b, ok := Lookup(class, key); ok && b.Column && b.Readable() {
			coverage[OID(b.OID)] = Complete
		}
	}
	for k, state := range status {
		b, ok := Lookup(class, string(k))
		if !ok {
			t.Fatal(class, k)
		}
		coverage[OID(b.OID)] = state
	}
	var bindings []VarBind
	for _, rec := range records {
		b, ok := Lookup(class, string(rec.symbol))
		if !ok || !b.Readable() || !b.Column {
			t.Fatal(class, rec.symbol, b)
		}
		bindings = append(bindings, VarBind{OID: OID(b.OID) + "." + OID(rec.index), Value: rec.value})
	}
	c := observedClient(t, bindings, coverage)
	c.profile.Store(&Profile{Driver: class})
	return c
}
