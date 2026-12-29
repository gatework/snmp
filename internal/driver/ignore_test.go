package driver

import (
	"encoding/json"
	"maps"
	"os"
	"testing"
)

func TestRecordedIgnore(t *testing.T) {
	data, err := os.ReadFile("../../testdata/ignore.json")
	if err != nil {
		t.Fatal(err)
	}
	var ref struct {
		Names, Types map[Index]string
		Rows         map[string]map[Index]int
	}
	if err = json.Unmarshal(data, &ref); err != nil {
		t.Fatal(err)
	}
	if len(ref.Rows) != len(ignoreRules) {
		t.Fatal(len(ignoreRules))
	}
	for class, want := range ref.Rows {
		r, ok := ignoreRules[class]
		if !ok {
			t.Fatal(class)
		}
		got := make(map[Index]int)
		for idx, label := range ref.Names {
			if r.source == "i_type" {
				label = ref.Types[idx]
			}
			if r.match(label, ref.Types[idx]) {
				got[idx] = 1
			}
		}
		if !maps.Equal(got, want) {
			t.Errorf("%s got %v want %v", class, got, want)
		}
	}
}

func TestIgnoredPorts(t *testing.T) {
	c := vendorPortsClient(t, "layer3.netsnmp", nil, capRecord{"i_index", "1", Value{Kind: Integer, Int: 1}}, capRecord{"i_description", "1", capText("lo0")})
	ids, e := c.IgnoredPorts(t.Context())
	if e != nil || len(ids.Data) != 1 || ids.Data[0] != 1 {
		t.Fatal(ids, e)
	}
}
