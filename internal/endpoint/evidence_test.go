package endpoint

import (
	"slices"
	"testing"

	"github.com/gatework/snmp/internal/model"
	"github.com/gatework/snmp/internal/neighbors"
	"github.com/gatework/snmp/internal/ports"
	"github.com/gatework/snmp/internal/switching"
)

func present[T any](v T) model.Field[T] { return model.Field[T]{State: model.Present, Value: v} }

func TestAttachmentRequiresIndependentProof(t *testing.T) {
	m := [6]byte{0, 1, 2, 3, 4, 5}
	f := switching.ForwardingEntry{Interface: present(model.IfIndex(7)), Port: present(model.BridgePort(2)), Key: switching.FDBIndex{MAC: m}, Status: present(switching.FDBLearned), VLANs: switching.NewVLANSet(1, 2)}
	client := ports.AuthorizationSession{Interface: 7, ClientMAC: present(m), Status: present(uint32(6)), VLAN: present(model.VLANIndex(1))}
	peer := neighbors.Neighbor{Protocol: neighbors.LLDP, Remote: neighbors.RemoteIndex{V2: true}, NearestBridge: present(true), PortSubtype: present(uint32(3)), PortID: present(m[:]), EnabledCapabilities: present([]byte{1, 0})}
	for _, name := range []string{"edge_only", "inferred_pvid_only", "authentication_only", "authorized", "station", "capable_only", "wrong_mac", "blocked", "inferred", "ap", "local", "same_port", "two_ports", "no_bridge", "mlt", "bridge_zero", "partial", "stale", "vlan_conflict", "pvid_conflict", "ambiguous_peer", "lag", "other_peer", "down", "ignored", "trunk", "unverified_agent", "other_agent", "identity_conflict"} {
		t.Run(name, func(t *testing.T) {
			port := &Interface{Up: true}
			e := Evidence{Complete: true, Ports: map[model.IfIndex]*Interface{7: port, 8: {Up: true}}}
			rows := []switching.ForwardingEntry{f}
			auth := []ports.AuthorizationSession{client}
			other := peer
			switch name {
			case "inferred_pvid_only":
				port.Role.PVID, port.Role.PVIDInferred = present(model.VLANIndex(1)), true
				auth = nil
			case "edge_only":
				port.Edge(switching.EdgePort{Operational: present(true)})
				auth = nil
			case "authentication_only":
				auth[0].Status.Value = 4
			case "station":
				auth = nil
				port.Peer(peer)
			case "capable_only":
				auth = nil
				other.Capabilities = peer.EnabledCapabilities
				other.EnabledCapabilities.State = model.Unknown
				port.Peer(other)
			case "wrong_mac":
				other.PortID = present([]byte{0, 1, 2, 3, 4, 9})
				port.Peer(other)
			case "blocked":
				auth[0].Status.Value = 7
				port.Peer(peer)
			case "inferred":
				other.Inferred = true
				port.Peer(other)
			case "local":
				e.Local = map[[6]byte]bool{m: true}
			case "same_port":
				rows = append(rows, f)
			case "two_ports":
				rows = append(rows, f)
				rows[1].Interface.Value = 8
			case "mlt":
				rows[0].Aggregate = present(model.IfIndex(6144))
				rows[0].DesignatedMember = present(model.IfIndex(7))
			case "bridge_zero":
				rows[0].Port = present(model.BridgePort(0))
			case "no_bridge":
				rows[0].Port.State = model.Absent
			case "partial":
				e.Complete = false
			case "stale":
				rows[0].Status.Value = switching.FDBInvalid
			case "pvid_conflict":
				port.Role.PVID = present(model.VLANIndex(2))
			case "ambiguous_peer":
				e.TrackPeer(peer)
			case "vlan_conflict":
				auth[0].VLAN.Value = 3
			case "lag":
				port.Role.Aggregated = true
			case "identity_conflict":
				e.SourceBarrier = IdentityConflict
			case "unverified_agent", "other_agent":
				if name == "unverified_agent" {
					other.NearestBridge.State = model.Unknown
				} else {
					other.NearestBridge = present(false)
				}
				other.Interface = present(model.IfIndex(8))
				e.TrackPeer(other)
				other.PortID = present([]byte{0, 1, 2, 3, 4, 9})
				port.Peer(other)
			case "other_peer":
				port.Peer(neighbors.Neighbor{Protocol: neighbors.CDP})
			case "down":
				port.Up = false
			case "ignored":
				port.Ignored = true
			case "trunk":
				port.Membership(switching.Membership{Untagged: present(false)})
			}
			got := e.Locate(m, rows, auth, name == "ap")
			want := slices.Contains([]string{"authorized", "bridge_zero", "station", "same_port", "unverified_agent", "other_agent"}, name)
			if len(got.Candidates) != len(rows) || want != (got.Confirmed.State == model.Present) || !want && len(got.Reasons)+len(got.Candidates[0].Barriers) == 0 {
				t.Fatalf("%+v", got)
			}
		})
	}
}
