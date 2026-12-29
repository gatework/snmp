package snmp_test

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/gatework/snmp"
)

// Discover publishes a new view. A previously borrowed Device keeps the
// standard profile, even when the same client's current driver changes.
func ExampleClient_Discover() {
	records := []snmp.VarBind{
		{OID: "1.3.6.1.2.1.1.1.0", Value: snmp.Value{Kind: snmp.Octets, Bytes: []byte("Cisco NX-OS demo")}},
		{OID: "1.3.6.1.2.1.1.2.0", Value: snmp.Value{Kind: snmp.ObjectID, OID: "1.3.6.1.4.1.9.1.1"}},
		{OID: "1.3.6.1.2.1.1.3.0", Value: snmp.Value{Kind: snmp.Unsigned, Uint: 100}},
		{OID: "1.3.6.1.2.1.1.5.0", Value: snmp.Value{Kind: snmp.Octets, Bytes: []byte("lab-sw")}},
		{OID: "1.3.6.1.2.1.1.7.0", Value: snmp.Value{Kind: snmp.Integer, Int: 6}},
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

	ctx := context.Background()
	standard := client.Device()
	device, err := client.Discover(ctx)
	if err != nil {
		panic(err)
	}
	system, err := device.System(ctx)
	if err != nil {
		panic(err)
	}
	fmt.Println(standard.Profile().Driver)
	fmt.Println(device.Profile().Driver, system.Data.Name.Value)
	// Output:
	// standard
	// layer3.nexus lab-sw
}

// A partial observation preserves valid rows. It cannot establish that
// a previously known interface disappeared.
func ExampleReadColumn_partial() {
	const root snmp.OID = "1.3.6.1.2.1.31.1.1.1.1"
	records := []snmp.VarBind{
		{OID: root + ".42", Value: snmp.Value{Kind: snmp.Octets, Bytes: []byte("uplink")}},
	}
	replay, err := snmp.NewReplay(records, map[snmp.OID]snmp.Completion{root: snmp.Partial}, time.Unix(100, 0))
	if err != nil {
		panic(err)
	}
	column, err := snmp.ReadColumn(context.Background(), replay, snmp.DefaultCatalog(),
		snmp.Column[string]{Symbol: "IF-MIB::ifName", Decode: snmp.Text})
	if err != nil && !errors.Is(err, snmp.ErrIncomplete) {
		panic(err)
	}
	if name := column.Data["42"]; name.State == snmp.Present {
		fmt.Println(name.Value)
	}
	fmt.Println("complete", column.Completion == snmp.Complete)
	// Output:
	// uplink
	// complete false
}

// One snapshot supports repeated lookups and iteration with no further walks.
func ExamplePorts_Snapshot() {
	const (
		index snmp.OID = "1.3.6.1.2.1.2.2.1.1"
		descr snmp.OID = "1.3.6.1.2.1.2.2.1.2"
		speed snmp.OID = "1.3.6.1.2.1.2.2.1.5"
		name  snmp.OID = "1.3.6.1.2.1.31.1.1.1.1"
		alias snmp.OID = "1.3.6.1.2.1.31.1.1.1.18"
	)
	coverage := map[snmp.OID]snmp.Completion{
		index: snmp.Complete, descr: snmp.Complete, name: snmp.Complete,
		speed: snmp.Complete, alias: snmp.Complete,
	}
	records := []snmp.VarBind{
		{OID: index + ".42", Value: snmp.Value{Kind: snmp.Integer, Int: 42}},
		{OID: name + ".42", Value: snmp.Value{Kind: snmp.Octets, Bytes: []byte("xe42")}},
		{OID: speed + ".42", Value: snmp.Value{Kind: snmp.Unsigned, Uint: 1_000_000_000}},
	}
	reader, err := snmp.NewReplay(records, coverage, time.Unix(100, 0))
	if err != nil {
		panic(err)
	}
	client, err := snmp.New(reader)
	if err != nil {
		panic(err)
	}
	defer client.Close()

	sample, err := client.Device().Ports().Snapshot(context.Background(), snmp.PortQuery{})
	if err != nil {
		panic(err)
	}
	for port := range sample.Data.All() {
		if port.Name.State == snmp.Present {
			fmt.Println(port.Index, port.Name.Value)
		}
	}
	if port, ok := sample.Data.Lookup(42); ok && port.BPS.State == snmp.Present {
		fmt.Println(port.BPS.Value, port.Alias.State == snmp.Absent)
	}
	// Output:
	// 42 xe42
	// 1000000000 true
}

// One FDB entry can belong to several VLANs. Querying the result after the
// connection has closed cannot trigger another walk.
func ExampleDevice_Collect() {
	const fdb snmp.OID = "1.3.6.1.2.1.17.7.1.2.2.1.2"
	const status snmp.OID = "1.3.6.1.2.1.17.7.1.2.2.1.3"
	const bridge snmp.OID = "1.3.6.1.2.1.17.1.4.1.2"
	const database snmp.OID = "1.3.6.1.2.1.17.7.1.4.2.1.3"
	const suffix = ".7.0.17.34.51.68.85"
	records := []snmp.VarBind{
		{OID: fdb + suffix, Value: snmp.Value{Kind: snmp.Integer, Int: 9}},
		{OID: status + suffix, Value: snmp.Value{Kind: snmp.Integer, Int: 3}},
		{OID: bridge + ".9", Value: snmp.Value{Kind: snmp.Integer, Int: 42}},
		{OID: database + ".0.100", Value: snmp.Value{Kind: snmp.Unsigned, Uint: 7}},
		{OID: database + ".0.200", Value: snmp.Value{Kind: snmp.Unsigned, Uint: 7}},
	}
	coverage := map[snmp.OID]snmp.Completion{fdb: snmp.Complete, status: snmp.Complete, bridge: snmp.Complete, database: snmp.Complete}
	replay, err := snmp.NewReplay(records, coverage, time.Unix(123, 0))
	if err != nil {
		panic(err)
	}
	client, err := snmp.New(replay)
	if err != nil {
		panic(err)
	}
	snapshot, err := client.Device().Collect(context.Background(), snmp.CollectionQuery{Learning: &snmp.LearningQuery{}})
	if closeErr := client.Close(); closeErr != nil {
		panic(closeErr)
	}
	if err != nil {
		panic(err)
	}
	rows := snapshot.Learning().LookupMAC([6]byte{0, 17, 34, 51, 68, 85})
	for _, row := range rows.Data {
		fmt.Println(row.Interface.Value, row.VLANs.Values(), row.Status.Value == snmp.FDBLearned)
	}
	// Output: 42 [100 200] true
}

// A direct instance query can use recordings with no identity fields. The
// callback consumes completed devices serially, regardless of input order.
func ExampleBatchCollector_Collect() {
	ids := []string{"west", "east"}
	inventory := map[string]string{"west": "xe12", "east": "Gi0/12"}
	collector := snmp.BatchCollector{
		Dial: func(_ context.Context, id string) (*snmp.Client, error) {
			label, ok := inventory[id]
			if !ok {
				return nil, errors.New("unknown asset")
			}
			recording, err := snmp.NewReplay([]snmp.VarBind{{
				OID:   "1.3.6.1.2.1.31.1.1.1.1.12",
				Value: snmp.Value{Kind: snmp.Octets, Bytes: []byte(label)},
			}}, nil, time.Unix(100, 0))
			if err != nil {
				return nil, err
			}
			return snmp.New(recording, snmp.WithDeviceID(id))
		},
	}
	query := snmp.CollectionQuery{
		Methods: []snmp.MethodQuery{{Name: "IF-MIB::ifName", Exact: "12"}},
	}
	labels := make([]string, len(ids))
	report, err := collector.Collect(context.Background(), ids, query, func(_ context.Context, result snmp.DeviceResult) error {
		if result.Snapshot != nil {
			for m := range result.Snapshot.MethodResults() {
				for _, row := range m.Sample.Data {
					if row.Value.State == snmp.Present {
						labels[result.Index] = string(row.Value.Value.Bytes)
					}
				}
			}
		}
		return nil
	})
	if err != nil {
		panic(err)
	}
	for _, r := range report.Receipts {
		fmt.Println(r.DeviceID, labels[r.Index], r.Status, r.Delivery)
	}
	// Output:
	// west xe12 complete delivered
	// east Gi0/12 complete delivered
}
