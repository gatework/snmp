package snmp_test

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gosnmp/gosnmp"

	snmp "github.com/gatework/snmp"
)

// All agents expose VLAN 100. Only the agent's identity and wire data vary.
// In particular the two Cisco switches use different tables and indexes.
func TestOpenVendorVLANs(t *testing.T) {
	t.Parallel()
	const (
		vtp    = "CISCO-VTP-MIB::vtpVlanName"
		tplink = "TPLINK-DOT1Q-VLAN-MIB::dot1qVlanDescription"
		static = "Q-BRIDGE-MIB::dot1qVlanStaticName"
	)
	for _, tc := range []struct {
		desc, product  string
		services       int
		vendor, driver string
		source         snmp.Symbol
		vlanName       string
	}{
		// CISCO-PRODUCTS-MIB::catalyst355024 and ::ciscoC130024T4X.
		{"Cisco C3550", "9.1.366", 6, "Cisco", "layer3.c3550", vtp, "production"},
		{"Catalyst 1300 Series Managed Switch", "9.1.3239", 6, "Cisco", "layer3.c1300", static, "staff"},
		{"", "9.1.366", 0, "Cisco", "layer3.c3550", vtp, "oid-only-c3550"},
		{"", "9.1.3239", 0, "Cisco", "layer3.c1300", static, "oid-only-c1300"},
		{"Cisco C3550", "9.1.3239", 6, "", "standard", static, "conflict-series"},
		// TPLINK-PRODUCTS-MIB::tplink-tlsg3428.
		{"TL-SG3428 1.3.2", "11863.5.40", 2, "TP-Link", "layer2.tplink", tplink, "guests"},
		{"", "11863.5.40", 0, "TP-Link", "layer2.tplink", tplink, "oid-only-tplink"},
		{"Cisco C3550 conflicting banner", "2011.1", 6, "", "standard", static, "conflict-vendor"},
		{"Lab appliance", "32473.1", 0, "", "standard", static, "lab"},
	} {
		t.Run(tc.vlanName, func(t *testing.T) {
			t.Parallel()
			gets := map[string]gosnmp.SnmpPDU{
				".1.3.6.1.2.1.1.1.0": {Type: gosnmp.OctetString, Value: []byte(tc.desc)},
				".1.3.6.1.2.1.1.2.0": {Type: gosnmp.ObjectIdentifier, Value: ".1.3.6.1.4.1." + tc.product},
				".1.3.6.1.2.1.1.7.0": {Type: gosnmp.Integer, Value: tc.services},
			}
			if tc.desc == "" {
				gets[".1.3.6.1.2.1.1.1.0"] = gosnmp.SnmpPDU{Type: gosnmp.NoSuchObject}
				gets[".1.3.6.1.2.1.1.7.0"] = gosnmp.SnmpPDU{Type: gosnmp.NoSuchObject}
			}
			column := func(symbol snmp.Symbol) string {
				t.Helper()
				oid, err := snmp.DefaultCatalog().Resolve(symbol)
				if err != nil {
					t.Fatal(err)
				}
				return "." + string(oid)
			}
			walks := make(map[string][]gosnmp.SnmpPDU)
			key := ".100"
			if tc.source == vtp {
				key = ".7.100"
			}
			if tc.source == static {
				// An empty current table enables the standard static fallback.
				current := column("Q-BRIDGE-MIB::dot1qVlanFdbId")
				walks[current] = []gosnmp.SnmpPDU{{Name: current, Type: gosnmp.EndOfMibView}}
			}
			root := column(tc.source)
			walks[root] = []gosnmp.SnmpPDU{
				{Name: root + key, Type: gosnmp.OctetString, Value: []byte(tc.vlanName)},
				{Name: root + key, Type: gosnmp.EndOfMibView},
			}

			cfg, startCollection := openAgent(t, gets, walks)
			client, err := snmp.Open(t.Context(), cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			d := client.Device()
			platform := d.Platform()
			if !strings.EqualFold(platform.Vendor, tc.vendor) || platform.Driver != tc.driver {
				t.Fatalf("got platform %+v, want %q via %q", platform, tc.vendor, tc.driver)
			}
			if tc.vendor == "Cisco" && (platform.Model.State != snmp.Present || platform.Model.Value == "") {
				t.Fatalf("missing Cisco product model for %s", tc.product)
			}
			if strings.HasPrefix(tc.vlanName, "conflict-") && (platform.Rule != "conflict" || platform.Model.State == snmp.Present) {
				t.Fatalf("accepted conflicting identity %+v", platform)
			}
			startCollection()
			vlans, err := d.Switching().VLANs(t.Context())
			if err != nil || vlans.Completion != snmp.Complete || len(vlans.Data) != 1 {
				t.Fatalf("VLANs = %+v, err = %v", vlans, err)
			}
			v := vlans.Data[0]
			if v.Source != tc.source || v.Index != 100 || v.Name.State != snmp.Present || v.Name.Value != tc.vlanName {
				t.Fatalf("VLAN = %+v, want %s via %s", v, tc.vlanName, tc.source)
			}
			if tc.source == vtp && (v.Domain.State != snmp.Present || v.Domain.Value != 7) ||
				tc.source != vtp && v.Domain.State == snmp.Present {
				t.Fatalf("unexpected VTP domain %+v", v.Domain)
			}
		})
	}
}

func openAgent(t *testing.T, gets map[string]gosnmp.SnmpPDU, walks map[string][]gosnmp.SnmpPDU) (snmp.Config, func()) {
	t.Helper()
	server, port := loopback(t)
	var collecting atomic.Bool
	done := make(chan error, 1)
	go func() { done <- serveOpen(server, gets, walks, &collecting) }()
	t.Cleanup(func() {
		server.Close()
		if err := <-done; err != nil {
			t.Error(err)
		}
	})
	cfg := snmp.Config{Target: "127.0.0.1", Port: port, Community: "reader-fixture", Timeout: time.Second}
	return cfg, func() { collecting.Store(true) }
}

// Restrict each phase to its expected wire requests. Any other vendor
// lookup, premature walk, or repeated identity probe fails the test.
func serveOpen(conn *net.UDPConn, gets map[string]gosnmp.SnmpPDU, walks map[string][]gosnmp.SnmpPDU, collecting *atomic.Bool) error {
	codec := &gosnmp.GoSNMP{Version: gosnmp.Version2c}
	for {
		buf := make([]byte, 4096)
		n, addr, err := conn.ReadFromUDP(buf)
		if errors.Is(err, net.ErrClosed) {
			if len(gets)+len(walks) != 0 {
				return fmt.Errorf("missing %d identity reads and %d VLAN walks", len(gets), len(walks))
			}
			return nil
		}
		if err != nil {
			return err
		}
		q, err := codec.SnmpDecodePacket(buf[:n])
		if err != nil {
			return err
		}
		p := codec.MkSnmpPacket(gosnmp.GetResponse, nil, 0, 0)
		p.Community, p.RequestID = q.Community, q.RequestID
		for _, item := range q.Variables {
			oid := item.Name
			if !collecting.Load() {
				value, ok := gets[oid]
				if !ok || q.PDUType != gosnmp.GetRequest {
					return fmt.Errorf("unexpected discovery request %v for %s", q.PDUType, oid)
				}
				value.Name = oid
				p.Variables = append(p.Variables, value)
				delete(gets, oid)
				continue
			}
			rows, ok := walks[oid]
			if !ok || q.PDUType != gosnmp.GetBulkRequest {
				return fmt.Errorf("unexpected VLAN request %v for %s", q.PDUType, oid)
			}
			p.Variables = append(p.Variables, rows...)
			delete(walks, oid)
		}
		wire, err := p.MarshalMsg()
		if err != nil {
			return err
		}
		if _, err := conn.WriteToUDP(wire, addr); err != nil {
			return err
		}
	}
}

func requireOpenError(t *testing.T, client *snmp.Client, err, want error) {
	t.Helper()
	if client != nil {
		client.Close()
		t.Fatal("failed discovery returned a client")
	}
	if !errors.Is(err, want) {
		t.Fatalf("Open returned %v, want %v", err, want)
	}
}

func TestOpenDiscoveryBudget(t *testing.T) {
	t.Parallel()
	// A usable sysObjectID with the other fields explicitly absent is
	// sufficient. An interrupted observation must not publish that identity.
	cfg, _ := openAgent(t, map[string]gosnmp.SnmpPDU{
		".1.3.6.1.2.1.1.2.0": {Type: gosnmp.ObjectIdentifier, Value: ".1.3.6.1.4.1.9.1.3239"},
	}, nil)
	cfg.MaxRequests = 1
	client, err := snmp.Open(t.Context(), cfg)
	requireOpenError(t, client, err, snmp.ErrBudgetExceeded)
}

func TestOpenMissingIdentity(t *testing.T) {
	t.Parallel()
	cfg, _ := openAgent(t, map[string]gosnmp.SnmpPDU{
		".1.3.6.1.2.1.1.1.0": {Type: gosnmp.NoSuchObject},
		".1.3.6.1.2.1.1.2.0": {Type: gosnmp.NoSuchObject},
		".1.3.6.1.2.1.1.7.0": {Type: gosnmp.NoSuchObject},
	}, nil)
	client, err := snmp.Open(t.Context(), cfg)
	requireOpenError(t, client, err, snmp.ErrMissing)
}

func TestOpenCanceled(t *testing.T) {
	t.Parallel()
	cfg, _ := openAgent(t, nil, nil)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	client, err := snmp.Open(ctx, cfg)
	requireOpenError(t, client, err, context.Canceled)
}
