package driver

import (
	"errors"
	"testing"
)

func TestVSX(t *testing.T) {
	for _, tc := range []struct {
		role   uint64
		port   string
		active bool
	}{
		{1, " lag42\x00", true}, {3, " lag42\x00", true}, {3, "0", false},
	} {
		f := lagFixture(t, "layer3.arubacx", lagBitmap)
		f.put(t, ifDescr, "100", capText("lag42"))
		f.put(t, ifDescr, "101", capText("lag007"))
		f.put(t, vsxType, "100", capUint(2))
		f.put(t, vsxType, "101", capUint(2))
		f.put(t, vsxType, "102", capUint(1))
		f.put(t, vsxRole, "", capUint(tc.role))
		f.put(t, vsxPort, "", capText(tc.port))
		f.put(t, vsxStatus, "", capUint(3))
		f.put(t, vsxMAC, "", capText("00:11:22:33:44:55"))
		f.put(t, vsxPeer, "", capText("192.0.2.3"))
		result, err := f.client(t).Aggregation(t.Context())
		d, ok := result.Data.Domains["vsx"]
		if err != nil || ok != tc.active {
			t.Fatal(result, err)
		}
		if !ok {
			continue
		}
		g := result.Data.Groups[101]
		if d.Peer.Value.String() != "192.0.2.3" || d.PeerLink.Value != 100 || d.SystemMAC.Value[5] != 85 || d.Role.Value != uint32(tc.role) || g == nil || g.MC == nil || g.MC.Group != "7" || len(result.Data.Groups) != 2 {
			t.Fatal(d, g)
		}
	}
}

func TestRapidDomains(t *testing.T) {
	for _, tc := range []struct {
		id, virtual, physical, want string
		count                       int
	}{
		{"layer3.voss", "192.0.2.4", "192.0.2.5", "vist", 1},
		{"layer3.passport", "192.0.2.4", "192.0.2.5", "vist", 2},
		{"layer3.passport", "0.0.0.0", "192.0.2.5", "ist", 1},
		{"layer3.passport", "0.0.0.0", "0.0.0.0", "", 0},
	} {
		f := lagFixture(t, tc.id, rapidDP, rapidPorts)
		f.put(t, rapidIndex, "1", capUint(80))
		f.put(t, rapidIndex, "2", capUint(90))
		f.put(t, rcType, "1", capUint(3))
		f.put(t, rcType, "2", capUint(4))
		f.put(t, rcRunningType, "1", capUint(1))
		f.put(t, rcSystem, "", capBytes(0, 17, 34, 51, 68, 85))
		f.put(t, "RAPID-CITY::rcVirtualIstPeerIp", "", capText(tc.virtual))
		f.put(t, "RAPID-CITY::rcVirtualIstSessionStatus", "", capUint(1))
		f.put(t, "RAPID-CITY::rcVirtualIstVlanId", "", capUint(22))
		f.put(t, "RAPID-CITY::rcMltIstPeerIp", "", capText(tc.physical))
		f.put(t, "RAPID-CITY::rcMltIstSessionStatus", "", capUint(1))
		f.put(t, "RAPID-CITY::rcMltIstVlanId", "", capUint(23))
		result, err := f.client(t).Aggregation(t.Context())
		g, peer := result.Data.Groups[80], result.Data.Groups[90]
		if err != nil || len(result.Data.Domains) != tc.count || peer == nil || !peer.PeerLink {
			t.Fatal(result, err)
		}
		if tc.want != "" && (g == nil || g.MC == nil || g.MC.Domain != tc.want || g.MC.State.Value != 1) {
			t.Fatal(g)
		}
	}
}

func TestExtremeDomain(t *testing.T) {
	const key Index = "4.80.101.101.114"
	f := lagFixture(t, "layer3.extreme")
	f.put(t, extremeLoadshare, "5.5", capUint(1))
	f.put(t, extremeLoadshare, "5.6", capUint(1))
	f.put(t, mlagPeer, key, capText("192.0.2.6"))
	f.put(t, mlagMAC, key, capBytes(0, 17, 34, 51, 68, 85))
	f.put(t, mlagStatus, key, capUint(1))
	f.put(t, mlagID, "6", capUint(22))
	f.put(t, mlagPortPeer, "6", capText("Peer"))
	f.put(t, mlagPortState, "6", capUint(1))
	f.put(t, mlagID, "8", capUint(33))
	f.put(t, mlagPortPeer, "8", capText("Peer"))
	f.put(t, mlagPortState, "8", capUint(2))
	got, err := f.client(t).Aggregation(t.Context())
	g, single := got.Data.Groups[5], got.Data.Groups[8]
	if err != nil || got.Data.Domains["Peer"].Peer.Value.String() != "192.0.2.6" || g == nil || len(g.Members) != 2 || g.MC == nil || g.MC.Group != "22" || single == nil || single.MC.State.Value != 2 {
		t.Fatal(got, g, single, err)
	}
	f.tables[switchRoot(t, mlagPeer)] = Partial
	got, err = f.client(t).Aggregation(t.Context())
	if !errors.Is(err, ErrIncomplete) || got.Completion != Partial || got.Data.Domains["Peer"].Peer.Value.String() != "192.0.2.6" {
		t.Fatal(got, err)
	}
}
