package snmp_test

import (
	"context"
	"fmt"
	"net/netip"
	"time"

	"github.com/gatework/snmp"
)

func ExampleSwitching_PVID() {
	const mapping snmp.OID = "1.3.6.1.2.1.17.1.4.1.2"
	records := []snmp.VarBind{
		{OID: mapping + ".8", Value: snmp.Value{Kind: snmp.Integer, Int: 42}},
		{OID: "1.3.6.1.2.1.17.7.1.4.5.1.1.8", Value: snmp.Value{Kind: snmp.Unsigned, Uint: 100}},
	}
	r, err := snmp.NewReplay(records, map[snmp.OID]snmp.Completion{mapping: snmp.Complete}, time.Unix(100, 0))
	if err != nil {
		panic(err)
	}
	c, err := snmp.New(r)
	if err != nil {
		panic(err)
	}
	defer c.Close()
	sample, err := c.Device().Switching().PVID(context.Background(), 42)
	if err != nil {
		panic(err)
	}
	row := sample.Data
	if row.PVID.State == snmp.Present && !row.Inferred {
		fmt.Println(row.Interface, row.Source, row.Index, row.PVID.Value)
	}
	// Output: 42 Q-BRIDGE-MIB::dot1qPvid 8 100
}

func ExampleWireless_SSIDs() {
	root, err := snmp.DefaultCatalog().Resolve("IEEE802dot11-MIB::dot11DesiredSSID")
	if err != nil {
		panic(err)
	}
	records := []snmp.VarBind{{OID: root + ".9", Value: snmp.Value{Kind: snmp.Octets, Bytes: []byte("lab\x00wifi")}}}
	r, err := snmp.NewReplay(records, map[snmp.OID]snmp.Completion{root: snmp.Complete}, time.Unix(100, 0))
	if err != nil {
		panic(err)
	}
	c, err := snmp.New(r)
	if err != nil {
		panic(err)
	}
	defer c.Close()
	d := c.Device()
	fmt.Println(d.Capabilities().Reads.SSIDs.Provider)
	sample, err := d.Wireless().SSIDs(context.Background())
	if err != nil {
		panic(err)
	}
	for _, ssid := range sample.Data {
		if ssid.Name.State == snmp.Present && ssid.Interface.State == snmp.Present {
			fmt.Printf("%d %q\n", ssid.Interface.Value, ssid.Name.Value)
		}
	}
	// Output:
	// standard
	// 9 "lab\x00wifi"
}

func ExampleNeighbor_PreferredIPv4() {
	n := snmp.Neighbor{ManagementAddresses: []netip.Addr{
		netip.MustParseAddr("169.254.0.1"),
		netip.MustParseAddr("192.0.2.10"),
		netip.MustParseAddr("192.0.2.2"),
	}}
	if addr, ok := n.PreferredIPv4(); ok {
		fmt.Println(addr, len(n.ManagementAddresses))
	}
	// Output: 192.0.2.2 3
}
