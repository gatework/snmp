package driver

import (
	"encoding/json"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"
)

func TestRecordedContexts(t *testing.T) {
	blob, err := os.ReadFile("../../testdata/contexts.json")
	if err != nil {
		t.Fatal(err)
	}
	var drivers []struct {
		Driver   string
		Features map[string][]string
		Contexts []struct {
			Kind, ID string
			Expected map[string]string
		}
	}
	if err = json.Unmarshal(blob, &drivers); err != nil {
		t.Fatal(err)
	}
	if len(drivers) != 4 {
		t.Fatal("missing fixture drivers")
	}
	for _, tc := range drivers {
		c := vrfClient(t, "layer3."+strings.ToLower(tc.Driver), "", nil, capRecord{cContextMappingVRFName, vrfRed, capText("blue")}, capRecord{cContextMappingVRFName, "5.109.115.116.45.51", capText("")}, capRecord{vrfRCName, "7", capText("blue")}, capRecord{vrfRCContext, "7", capText("branch")})
		for feature, want := range tc.Features {
			got, e := c.ContextKinds(t.Context(), feature)
			if e != nil || !slices.Equal(got, want) {
				t.Errorf("%s %s %v want %v (%v)", tc.Driver, feature, got, want, e)
			}
		}
		for _, query := range tc.Contexts {
			cell, e := c.ContextSpec(t.Context(), query.Kind, query.ID)
			fields := map[string]string{"id": cell.Value.ID, "kind": cell.Value.Kind, "v3": cell.Value.V3, "v2c": cell.Value.V2Template}
			if e != nil || (cell.State == Present) != (query.Expected != nil) {
				t.Errorf("%s %v got %v %v", tc.Driver, query, cell, e)
			}
			for k, v := range query.Expected {
				if fields[k] != v {
					t.Errorf("%s %v got %v", tc.Driver, query, fields)
				}
			}
		}
	}
}

func TestScopeLookupPartial(t *testing.T) {
	c := vrfClient(t, "layer3.nexus", "", map[Symbol]Completion{cContextMappingVRFName: Partial}, capRecord{cContextMappingVRFName, vrfRed, capText("blue")})
	spec, err := c.ContextSpec(t.Context(), "vrf", "blue")
	if !errors.Is(err, ErrIncomplete) || spec.State == Present {
		t.Fatal(spec, err)
	}
	for _, id := range []string{"-1", "0", "01", "4095", "a"} {
		if _, e := c.ContextSpec(t.Context(), "vlan", id); !errors.Is(e, ErrMalformed) {
			t.Fatal(id, e)
		}
	}
}

func TestContextUnavailableOrAmbiguous(t *testing.T) {
	t.Parallel()
	missing := vrfClient(t, "layer3.nexus", "", map[Symbol]Completion{cContextMappingVRFName: Unsupported})
	if spec, err := missing.ContextSpec(t.Context(), "vrf", "blue"); spec.State == Present || !errors.Is(err, ErrUnsupported) {
		t.Error(spec, err)
	}
	for _, duplicate := range []string{"blue", "green"} {
		voss := vrfClient(t, "layer3.voss", "", nil, capRecord{vrfRCName, "7", capText("blue")}, capRecord{vrfRCContext, "7", capText("branch")}, capRecord{vrfRCName, "9", capText(duplicate)}, capRecord{vrfRCContext, "9", capText("branch")})
		if spec, err := voss.ContextSpec(t.Context(), "vrf", "blue"); spec.State == Present || !errors.Is(err, ErrMalformed) {
			t.Error(spec, err)
		}
	}
}
