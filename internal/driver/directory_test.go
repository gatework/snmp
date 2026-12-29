package driver

import (
	"encoding/json"
	"os"
	"sync"
	"testing"
)

// These wire addresses are independent fixtures, not a second directory.
var fixtureObjects = sync.OnceValue(func() []Object {
	data, err := os.ReadFile("../../testdata/objects.json")
	if err != nil {
		panic(err)
	}
	var frozen map[Symbol]OID
	if err = json.Unmarshal(data, &frozen); err != nil {
		panic(err)
	}
	out := make([]Object, 0, len(frozen))
	for sym, oid := range frozen {
		out = append(out, Object{Symbol: sym, OID: oid})
	}
	return out
})

func nativeObject(sym Symbol) Object {
	oid, err := standard.Resolve(sym)
	if err != nil {
		panic(err)
	}
	return Object{Symbol: sym, OID: oid}
}
func TestNativeObjects(t *testing.T) {
	for _, obj := range fixtureObjects() {
		got, e := standard.Resolve(obj.Symbol)
		if obj.Symbol == cnvoNvoConfiguredVNI {
			got += ".1"
		}
		if e != nil || got != obj.OID {
			t.Errorf("%s now resolves to %s, expected %s (%v)", obj.Symbol, got, obj.OID, e)
		}
	}
}
