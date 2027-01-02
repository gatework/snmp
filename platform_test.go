package snmp_test

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/gatework/snmp"
)

func TestPlatformRules(t *testing.T) {
	t.Parallel()
	const rules = `{"version":1,"rules":[
		{"id":"edge","match":{"vendor":"Arista","model":"^DCS7050","version":"^4[.]29[.]"},
		 "providers":{"switching":"layer3.nexus"},
		 "methods":{"site.label":{"sources":[{"symbol":"SNMPv2-MIB::sysName"}]}}},
		{"id":"other","match":{"vendor":"Cisco","model":"^DCS7050","version":"^4[.]29[.]"},
		 "providers":{"switching":"layer3.huawei"}}
	]}`
	ctx := t.Context()
	lib, err := snmp.LoadLibrary(ctx, snmp.LibraryConfig{Rules: []byte(rules)})
	if err != nil {
		t.Fatal(err)
	}
	r := fixtureMethods("Arista EOS version 4.29.1F")
	r.values["1.3.6.1.2.1.1.2.0"] = snmp.Value{Kind: snmp.ObjectID, OID: "1.3.6.1.4.1.30065.1.3011.7050.1958.128"}
	client := openClient(t, r, snmp.WithLibrary(lib))
	device, err := client.Discover(ctx)
	if err != nil {
		t.Fatal(err)
	}
	p := device.Platform()
	if p.Vendor != "arista" || p.Model.Value != "DCS7050TX128" || p.Version.Value != "4.29.1F" || p.Driver != "layer3.arista" {
		t.Fatal(p)
	}
	if p.Profile != device.Profile() || device.Capabilities().VLAN != "CISCO-VTP-MIB::vtpVlanName" || device.Capabilities().Service != "" {
		t.Fatal(p, device.Capabilities())
	}
	if resolve(t, device, "site.label").Describe().Rule != "edge" || r.reads != 3 || len(r.walks) > 0 {
		t.Fatal("rule binding must use the three discovery fields only")
	}
	kinds, err := device.ContextKinds(ctx, snmp.SpanningTreeFeature)
	if err != nil || !slices.Equal(kinds, []snmp.ScopeKind{snmp.VLANScope, snmp.MSTScope}) {
		t.Fatal(kinds, err)
	}
	spec, err := device.Context(ctx, snmp.Scope{Kind: snmp.VLANScope, Name: "17"})
	if err != nil || spec.State != snmp.Present || spec.Value.V3 != "vlan-17" {
		t.Fatal(spec, err)
	}
	kinds, err = device.ContextKinds(ctx, snmp.ForwardingFeature)
	if err != nil || !slices.Equal(kinds, []snmp.ScopeKind{snmp.VLANScope}) {
		t.Fatal(kinds, err)
	}
	next, err := client.Discover(ctx, snmp.Evidence{Firmware: "4.30.0"})
	if err != nil || next.Platform().Version.Value != "4.30.0" || device.Platform() != p {
		t.Fatal(err, device.Platform())
	}
	if _, err = next.Methods().Resolve("site.label"); !errors.Is(err, snmp.ErrUnsupported) || len(next.Providers()) != 0 {
		t.Fatal("previous selection leaked into the new view", err)
	}
}

func TestPlatformIdentityPinned(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	r := fixtureMethods("Arista EOS version 4.29.1F")
	r.values["1.3.6.1.2.1.1.2.0"] = snmp.Value{Kind: snmp.ObjectID, OID: "1.3.6.1.4.1.30065.1.3011.7050.1958.128"}
	c := openClient(t, r)
	d, err := c.Discover(ctx)
	if err != nil {
		t.Fatal(err)
	}
	snapshot, err := d.Collect(ctx, snmp.CollectionQuery{Inventory: &snmp.InventoryQuery{}})
	if err != nil || snapshot.Inventory().Platform() != d.Platform() {
		t.Fatal(err)
	}
	r.description = "Cisco C3550"
	r.values["1.3.6.1.2.1.1.2.0"] = snmp.Value{Kind: snmp.ObjectID, OID: "1.3.6.1.4.1.9.1.366"}
	next, err := c.Discover(ctx)
	if err != nil || next.Platform().Driver != "layer3.c3550" {
		t.Fatal(err)
	}
	before := r.reads
	asset, err := d.Inventory(ctx)
	if err != nil || asset.Data.Vendor != "arista" || asset.Data.Model != d.Platform().Model || asset.Data.Version != d.Platform().Version || r.reads != before {
		t.Fatal("inventory reread the device identity or mixed device views", err, asset)
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	if snapshot.Inventory().Platform() != d.Platform() {
		t.Fatal("detached inventory changed platform")
	}
}

func TestPlatformClassificationAndChangeBoundary(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	const rules = `{"version":1,"rules":[{"id":"test","match":{},"providers":{"switching":"layer3.nexus"}}]}`
	lib, err := snmp.LoadLibrary(ctx, snmp.LibraryConfig{Rules: []byte(rules)})
	if err != nil {
		t.Fatal(err)
	}
	for _, desc := range []string{"", "Cisco C3550"} {
		r := fixtureMethods(desc)
		r.values["1.3.6.1.2.1.1.2.0"] = snmp.Value{Kind: snmp.ObjectID, OID: ".1.3.6.1.4.1.09.01.3239"}
		delete(r.values, "1.3.6.1.2.1.1.7.0")
		c := openClient(t, r, snmp.WithLibrary(lib))
		d, err := c.Discover(ctx)
		if err != nil {
			t.Fatal(err)
		}
		system, err := d.System(ctx)
		if err != nil {
			t.Fatal(err)
		}
		p, err := system.Data.Profile()
		if err != nil || p != d.Profile() {
			t.Fatal(err, p, d.Profile())
		}
		offline, err := snmp.Match(snmp.Identity{ObjectID: ".1.3.6.1.4.1.09.01.3239", Description: desc})
		if err != nil || p != offline {
			t.Fatal(p, offline, err)
		}
		if desc == "" && (p.Driver != "layer3.c1300" || len(d.Providers()) != 1) {
			t.Fatal(d.Platform(), d.Providers())
		}
		if desc != "" && (p.Rule != "conflict" || d.Capabilities().VLAN != "Q-BRIDGE-MIB::dot1qVlanFdbId" || len(d.Providers()) != 0) {
			t.Fatal("conflicting device selected a private provider", d.Platform(), d.Capabilities())
		}
		if desc != "" {
			asset, issue := d.Inventory(ctx)
			if issue != nil || asset.Data.Model.State == snmp.Present || asset.Data.Vendor != "" {
				t.Fatal("conflicting product reused during inventory", issue, asset)
			}
		}
		checkChangeConflict(ctx, t, d.Changes(), snmp.Plan{})
		canceled, cancel := context.WithCancel(ctx)
		cancel()
		if _, err = c.Discover(canceled); !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
		checkChangeConflict(ctx, t, c.Device().Changes(), snmp.Plan{})
	}
}

func TestRadioCapabilityUsesViewCatalog(t *testing.T) {
	t.Parallel()
	const oid = "1.3.6.1.4.1.12356.120.4.1.1.14"
	channel := snmp.MIBObject{Module: "LAB-MIB", Name: "channel", OID: oid, Kind: "column", Column: true, Type: "INTEGER", Access: "ReadOnly",
		Indexes: []snmp.MIBIndex{{Name: "radio", Type: "INTEGER"}}}
	dir, err := snmp.DefaultCatalog().Extend([]snmp.MIBObject{channel})
	if err != nil {
		t.Fatal(err)
	}
	r := fixtureMethods("FortiAP")
	r.values["1.3.6.1.2.1.1.2.0"] = snmp.Value{Kind: snmp.ObjectID, OID: "1.3.6.1.4.1.12356.120.1"}
	for _, tc := range []struct {
		dir  snmp.Catalog
		want snmp.Symbol
	}{{snmp.DefaultCatalog(), ""}, {dir, "LAB-MIB::channel"}} {
		d, err := openClient(t, r, snmp.WithCatalog(tc.dir)).Discover(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if d.Platform().Driver != "layer2.fortiap" || d.Capabilities().Wireless != tc.want {
			t.Fatal(d.Platform(), d.Capabilities())
		}
	}
}

func TestReadOnlySwOSDiscovery(t *testing.T) {
	r := fixtureMethods("CSS326-24G-2S+ SwOS v2.16")
	r.values["1.3.6.1.2.1.1.2.0"] = snmp.Value{Kind: snmp.ObjectID, OID: "1.3.6.1.4.1.14988.2"}
	delete(r.values, "1.3.6.1.2.1.1.7.0")
	client := openClient(t, r)
	d, err := client.Discover(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if p := d.Platform(); p.Driver != "layer2.mikrotikswos" || p.Version.Value != "2.16" || p.Model.Value != "CSS326-24G-2S+" || p.OS != "swos" || d.Capabilities().PowerExtension != "MIKROTIK-MIB::mtxrPOEStatus" {
		t.Fatal(p, d.Capabilities())
	}
	if _, err = d.Changes().Plan(t.Context(), snmp.SetName("local-test")); !errors.Is(err, snmp.ErrChangeConflict) {
		t.Fatal(err)
	}
	if r.reads != 3 || len(r.walks) != 0 {
		t.Fatal(r.reads, r.walks)
	}
}

func TestReadStrategiesAreBoundToTheView(t *testing.T) {
	const rules = `{"version":1,"rules":[{"id":"fabric","match":{"vendor":"Arista"},
	"providers":{"routing":"layer3.nexus","switching":"layer3.extreme","ports":"layer3.sonic","wireless":"layer3.meraki"}}]}`
	lib, err := snmp.LoadLibrary(t.Context(), snmp.LibraryConfig{Rules: []byte(rules)})
	if err != nil {
		t.Fatal(err)
	}
	r := fixtureMethods("Arista EOS version 4.29.1F")
	r.values["1.3.6.1.2.1.1.2.0"] = snmp.Value{Kind: snmp.ObjectID, OID: "1.3.6.1.4.1.30065.1.3011.7050.1958.128"}
	c := openClient(t, r, snmp.WithLibrary(lib))
	if p := c.Device().Capabilities().Reads.PortIdentity; p.Provider != "standard" || !slices.Equal(p.Sources, []snmp.Symbol{"IF-MIB::ifIndex"}) {
		t.Fatal(p)
	}
	d, err := c.Discover(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	s := d.Capabilities().Reads
	if s.PortIdentity.Provider != "layer3.sonic" || s.PortIdentity.Sources[0] != "IF-MIB::ifDescr" || len(s.Forwarding.Sources) != 4 || s.Forwarding.Provider != "layer3.extreme" || len(s.PVID.Sources) != 2 || len(s.SSIDs.Sources) != 1 {
		t.Fatal(s)
	}
	if !slices.Equal(s.BGPPeers.Sources, []snmp.Symbol{"CISCO-BGP4-MIB::cbgpPeer2State", "BGP4-MIB::bgpPeerState"}) {
		t.Fatal(s.BGPPeers)
	}
	s.Forwarding.Sources[0] = ""
	delete(s.Neighbors, snmp.LLDP)
	fresh := d.Capabilities().Reads
	if len(fresh.Neighbors[snmp.LLDP].Sources) != 2 || fresh.Forwarding.Sources[0] == "" {
		t.Fatal(fresh)
	}
	for _, name := range []string{"extremeFdbMacExosFdbPortIfIndex", "cbgpPeer2State", "dot11DesiredSSID"} {
		if _, err := d.Methods().Resolve(name); err != nil {
			t.Error(name, err)
		}
	}
	if r.reads != 3 || len(r.walks) != 0 {
		t.Fatalf("unexpected I/O: %d %v", r.reads, r.walks)
	}
}
