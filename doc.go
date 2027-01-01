// Package snmp models managed devices through typed observations.
//
// [BatchCollector.Collect] applies one query to authorized asset IDs. It
// streams detached results in completion order and returns [BatchReport]
// receipts in input order. Inspect [CollectionSnapshot.MethodResults] for
// per-selector coverage, original values and device-specific fallbacks.
//
// [Ports.SampleCounters] captures one interval endpoint. Store that
// [CounterSnapshot] as JSON, then use [CompareCounters] with independently
// verified per-port bounds. Missing evidence is reported per metric.
// [Report.PageV2] exposes the observations for authorized tools.
//
// [Open] connects to a single target and selects vendor implementations
// from its system identity. Inspect [Device.Platform] for the inferred
// product and [Device.Capabilities] for the selected data sources.
//
// [New] borrows a [Reader], [Wrap] borrows a GoSNMP session and [Dial]
// opens a connection. These start with standard capabilities. [Client.Discover]
// publishes a new view through [Client.Device] without changing existing
// views. Call [Client.Close] to retire all views.
//
// [LoadLibrary] compiles local MIBs and declarative read rules. Install a
// library with [WithLibrary]. [Device.Methods] resolves business names and
// qualified MIB objects and numeric instances without I/O. [Method.Read], [Method.At] and
// [Method.Prefix] retain the raw evidence behind each [MethodRow].
//
// [Device.Collect] shares one collection across inventory, forwarding,
// ARP/ND and endpoint queries. Store the resulting [CollectionSnapshot] for
// offline lookups. [EndpointSnapshot] reports every candidate and separates
// evidence of a client from the operational role of the port.
//
// [Ports.Get] checks a single ifIndex. Use [Ports.Snapshot] for repeated
// lookups across selected interface tables. [Routing.BGPPeers],
// [Routing.OSPFNeighbors] and [Routing.OSPFv3Neighbors] retain each
// neighbor's source and complete row index in this protocol context.
//
// A [Sample] reports coverage independently of the state of each [Field].
// Partial observations may contain useful rows alongside an error.
//
// Cross-context reads require explicit authorization through [WithContextProvider]
// or [WithReplayScopes]. [Changes] separates planning, execution and verification.
package snmp
