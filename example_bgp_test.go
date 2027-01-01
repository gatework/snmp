package snmp_test

import (
	"context"
	"fmt"
	"time"

	"github.com/gatework/snmp"
)

// A standard view uses the four IPv4 octets as the peer index.
func ExampleRouting_BGPPeers() {
	const entry snmp.OID = "1.3.6.1.2.1.15.3.1"
	records := []snmp.VarBind{
		{OID: entry + ".2.192.0.2.1", Value: snmp.Value{Kind: snmp.Integer, Int: 6}},
		{OID: entry + ".9.192.0.2.1", Value: snmp.Value{Kind: snmp.Integer, Int: 64512}},
	}
	replay, err := snmp.NewReplay(records, map[snmp.OID]snmp.Completion{entry: snmp.Complete}, time.Unix(100, 0))
	if err != nil {
		panic(err)
	}
	client, err := snmp.New(replay)
	if err != nil {
		panic(err)
	}
	defer client.Close()
	peers, err := client.Device().Routing().BGPPeers(context.Background())
	if err != nil {
		panic(err)
	}
	for _, p := range peers.Data {
		if p.State.State == snmp.Present && p.RemoteAS.State == snmp.Present {
			fmt.Println(p.RemoteAddress.Address, p.RemoteAS.Value, p.State.Value)
		}
	}
	// Output:
	// 192.0.2.1 64512 established
}

// Discovery selects Cisco's dual-stack table. Keep the complete source
// index when storing a peer, including any address zone.
func ExampleRouting_BGPPeers_cisco() {
	const entry snmp.OID = "1.3.6.1.4.1.9.9.187.1.2.5.1"
	const index = ".2.16.32.1.13.184.0.0.0.0.0.0.0.0.0.0.0.1"
	records := []snmp.VarBind{
		{OID: "1.3.6.1.2.1.1.1.0", Value: snmp.Value{Kind: snmp.Octets, Bytes: []byte("Cisco NX-OS demo")}},
		{OID: "1.3.6.1.2.1.1.2.0", Value: snmp.Value{Kind: snmp.ObjectID, OID: "1.3.6.1.4.1.9.1.1"}},
		{OID: "1.3.6.1.2.1.1.7.0", Value: snmp.Value{Kind: snmp.Integer, Int: 6}},
		{OID: entry + ".3" + index, Value: snmp.Value{Kind: snmp.Integer, Int: 3}},
		{OID: entry + ".11" + index, Value: snmp.Value{Kind: snmp.Unsigned, Uint: 4200000001}},
	}
	replay, err := snmp.NewReplay(records, map[snmp.OID]snmp.Completion{entry: snmp.Complete}, time.Unix(100, 0))
	if err != nil {
		panic(err)
	}
	client, err := snmp.New(replay)
	if err != nil {
		panic(err)
	}
	defer client.Close()
	ctx := context.Background()
	device, err := client.Discover(ctx)
	if err != nil {
		panic(err)
	}
	peers, err := device.Routing().BGPPeers(ctx)
	if err != nil {
		panic(err)
	}
	for _, p := range peers.Data {
		if p.State.State == snmp.Present && p.RemoteAS.State == snmp.Present {
			fmt.Println(p.Source, p.RemoteAddress.Address, p.RemoteAS.Value, p.State.Value)
		}
	}
	// Output:
	// CISCO-BGP4-MIB::cbgpPeer2State 2001:db8::1 4200000001 active
}
