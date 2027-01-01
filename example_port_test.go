package snmp_test

import (
	"context"
	"fmt"
	"time"

	"github.com/gatework/snmp"
)

// An exact recording is sufficient. No complete table is needed.
func ExamplePorts_Get() {
	records := []snmp.VarBind{
		{OID: "1.3.6.1.2.1.2.2.1.1.42", Value: snmp.Value{Kind: snmp.Integer, Int: 42}},
		{OID: "1.3.6.1.2.1.2.2.1.2.42", Value: snmp.Value{Kind: snmp.Octets, Bytes: []byte("uplink")}},
		{OID: "1.3.6.1.2.1.31.1.1.1.1.42", Value: snmp.Value{Kind: snmp.Octets, Bytes: []byte("xe42")}},
		{OID: "1.3.6.1.2.1.31.1.1.1.18.42", Value: snmp.Value{Kind: snmp.Missing}},
		{OID: "1.3.6.1.2.1.2.2.1.5.42", Value: snmp.Value{Kind: snmp.Unsigned, Uint: 4_294_967_295}},
		{OID: "1.3.6.1.2.1.31.1.1.1.15.42", Value: snmp.Value{Kind: snmp.Unsigned, Uint: 10_000}},
	}
	replay, err := snmp.NewReplay(records, nil, time.Unix(100, 0))
	if err != nil {
		panic(err)
	}
	client, err := snmp.New(replay)
	if err != nil {
		panic(err)
	}
	defer client.Close()
	sample, err := client.Device().Ports().Get(context.Background(), 42)
	if err != nil {
		panic(err)
	}
	port := sample.Data
	if port.Name.State == snmp.Present && port.BPS.State == snmp.Present {
		fmt.Println(port.Index, port.Name.Value, port.BPS.Value, "bit/s")
	}
	// Output: 42 xe42 10000000000 bit/s
}
