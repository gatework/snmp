package driver_test

import (
	"context"
	"fmt"
	"time"

	info "github.com/gatework/snmp/internal/driver"
)

func ExampleClient_System() {
	input := []info.VarBind{
		{OID: "1.3.6.1.2.1.1.1.0", Value: info.Value{Kind: info.Octets, Bytes: []byte("Cisco NX-OS demo")}},
		{OID: "1.3.6.1.2.1.1.2.0", Value: info.Value{Kind: info.ObjectID, OID: "1.3.6.1.4.1.9.1.1"}},
		{OID: "1.3.6.1.2.1.1.3.0", Value: info.Value{Kind: info.Unsigned, Uint: 100}},
		{OID: "1.3.6.1.2.1.1.5.0", Value: info.Value{Kind: info.Octets, Bytes: []byte("lab-sw")}},
		{OID: "1.3.6.1.2.1.1.7.0", Value: info.Value{Kind: info.Integer, Int: 6}},
	}
	r, err := info.NewReplay(input, nil, time.Unix(100, 0))
	if err != nil {
		panic(err)
	}
	client, err := info.New(r)
	if err != nil {
		panic(err)
	}
	snapshot, err := client.System(context.Background())
	if err != nil {
		panic(err)
	}
	profile, err := snapshot.Data.Profile()
	if err != nil {
		panic(err)
	}
	fmt.Println(snapshot.Data.Name.Value, profile.Driver, profile.Rule)
	// Output: lab-sw layer3.nexus info-2983
}
