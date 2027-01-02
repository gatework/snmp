package inventory

import "testing"

func TestReadPlatformIdentity(t *testing.T) {
	for _, tc := range []struct {
		provider                   Provider
		vendor, os, model, version string
	}{
		{Provider{Driver: "layer2.mikrotikswos", Description: "CSS326-24G-2S+ SwOS v2.16"}, "mikrotik", "swos", "CSS326-24G-2S+", "2.16"},
		{Provider{Driver: "layer3.avayagateway", Description: "Avaya Inc., G450 Media Gateway SW Version 40.12.0"}, "avaya", "avaya", "G450", "40.12.0"},
		{Provider{Driver: "layer2.hp", Description: "HPE JL682A, InstantOn_1930_3.1.0.1"}, "hp", "hp", "JL682A", "3.1.0.1"},
		{Provider{Driver: "layer7.viptela", ObjectID: "1.3.6.1.4.1.41916.3.2.2"}, "cisco", "viptela", "vmanage", ""},
		{Provider{Driver: "layer7.viptela", ObjectID: "1.3.6.1.4.1.41916.3.2.2.1"}, "cisco", "viptela", "", ""},
		{Provider{Driver: "layer3.lancomsx", ObjectID: "1.3.6.1.4.1.2356.16.8.10000"}, "lancom", "lcos-sx", "", ""},
	} {
		v := tc.provider.Identity()
		if v.Vendor != tc.vendor || v.OS != tc.os || v.Model.Value != tc.model || v.Version.Value != tc.version {
			t.Errorf("%v got %+v", tc.provider, v)
		}
	}
}
