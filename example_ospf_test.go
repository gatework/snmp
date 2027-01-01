package snmp_test

import (
	"context"
	"fmt"
	"net/netip"
	"time"

	"github.com/gatework/snmp"
)

// The same IPv4 address can identify different neighbors on unnumbered links.
func ExampleRouting_OSPFNeighbors() {
	const state snmp.OID = "1.3.6.1.2.1.14.10.1.6"
	records := []snmp.VarBind{
		{OID: state + ".192.0.2.1.7", Value: snmp.Value{Kind: snmp.Integer, Int: 4}},
		{OID: state + ".192.0.2.1.9", Value: snmp.Value{Kind: snmp.Integer, Int: 8}},
	}
	coverage := map[snmp.OID]snmp.Completion{
		"1.3.6.1.2.1.14.10.1": snmp.Unsupported,
		state:                 snmp.Complete,
	}
	replay, err := snmp.NewReplay(records, coverage, time.Unix(100, 0))
	if err != nil {
		panic(err)
	}
	client, err := snmp.New(replay)
	if err != nil {
		panic(err)
	}
	defer client.Close()
	neighbors, err := client.Device().Routing().OSPFNeighbors(context.Background())
	if err != nil {
		panic(err)
	}
	for _, n := range neighbors.Data {
		if n.State.State == snmp.Present {
			fmt.Println(n.Address, n.AddressLessIndex, n.State.Value)
		}
	}
	// Output:
	// 192.0.2.1 7 twoWay
	// 192.0.2.1 9 full
}

// Keep the local interface with a link-local IPv6 address.
func ExampleRouting_OSPFv3Neighbors() {
	const (
		entry snmp.OID = "1.3.6.1.2.1.191.1.9.1"
		index snmp.OID = ".12.0.42"
	)
	records := []snmp.VarBind{
		{OID: entry + ".8" + index, Value: snmp.Value{Kind: snmp.Integer, Int: 8}},
		{OID: entry + ".4" + index, Value: snmp.Value{Kind: snmp.Integer, Int: 2}},
		{OID: entry + ".5" + index, Value: snmp.Value{Kind: snmp.Octets, Bytes: netip.MustParseAddr("fe80::a").AsSlice()}},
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
	neighbors, err := client.Device().Routing().OSPFv3Neighbors(context.Background())
	if err != nil {
		panic(err)
	}
	for _, n := range neighbors.Data {
		if n.Address.State == snmp.Present && n.State.State == snmp.Present {
			fmt.Println(n.Interface, n.InstanceID, n.RouterID, n.Address.Value, n.State.Value)
		}
	}
	// Output:
	// 12 0 42 fe80::a full
}
