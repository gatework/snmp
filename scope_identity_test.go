package snmp_test

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/gosnmp/gosnmp"

	"github.com/gatework/snmp"
)

func TestScopeValidatesSDKReaderIdentity(t *testing.T) {
	t.Parallel()
	client := func(version gosnmp.SnmpVersion, name string) *snmp.Client {
		local, remote := net.Pipe()
		t.Cleanup(func() { local.Close(); remote.Close() })
		session := &gosnmp.GoSNMP{Conn: local, Timeout: time.Second, Version: version,
			ContextName: name, SecurityModel: gosnmp.UserSecurityModel,
			SecurityParameters: &gosnmp.UsmSecurityParameters{UserName: "fixture"}}
		c, err := snmp.Wrap(session, 1, snmp.WithDeviceID("sw-1"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		return c
	}
	defaultV3 := client(gosnmp.Version3, "")
	blue := client(gosnmp.Version3, "blue")
	v2 := client(gosnmp.Version2c, "")
	address, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { address.Close() })
	dial := func(cfg snmp.Config) *snmp.Client {
		cfg.Target = "127.0.0.1"
		cfg.Port = uint16(address.LocalAddr().(*net.UDPAddr).Port)
		c, err := snmp.Dial(t.Context(), cfg, snmp.WithDeviceID("sw-1"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		return c
	}
	v3Dial := dial(snmp.Config{Version: snmp.Version3, V3: snmp.V3Config{Username: "fixture"}})
	v2Dial := dial(snmp.Config{ContextID: "red", Community: "fixture"})
	for _, tc := range []struct {
		name                string
		source              *snmp.Client
		version             snmp.Version
		contextID, deviceID string
		ok                  bool
	}{
		{"wrapped default v3", defaultV3, snmp.Version3, "blue", "sw-1", false},
		{"dialed default v3", v3Dial, snmp.Version3, "blue", "sw-1", false},
		{"known v3", blue, snmp.Version3, "blue", "sw-1", true},
		{"wrong named context", blue, snmp.Version3, "red", "sw-1", false},
		{"wrong protocol", blue, snmp.Version2c, "blue", "sw-1", false},
		{"wrong device", blue, snmp.Version3, "blue", "sw-2", false},
		{"wrapped v2c caller label", v2, snmp.Version2c, "provider-label", "sw-1", true},
		{"wrapped v2c misreported", v2, snmp.Version3, "blue", "sw-1", false},
		{"dialed implicit v2c", v2Dial, snmp.Version2c, "red", "sw-1", true},
		{"wrong v2c label", v2Dial, snmp.Version2c, "green", "sw-1", false},
		{"wrong v2c version", v2Dial, snmp.Version1, "red", "sw-1", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			for _, r := range []snmp.Reader{tc.source.Reader(), openClient(t, tc.source.Reader()).Reader()} {
				provider := func(_ context.Context, _ snmp.ContextSpec, use func(snmp.ScopeBinding) error) error {
					return use(snmp.ScopeBinding{Reader: r, Version: tc.version, ProtocolContext: tc.contextID})
				}
				base := openClient(t, borrowed{recorded(t, "root")}, snmp.WithDeviceID(tc.deviceID), snmp.WithContextProvider(provider))
				called := false
				err := base.Device().InScope(t.Context(), snmp.Scope{Kind: snmp.VRFScope, Name: "blue"}, func(*snmp.Device) error { called = true; return nil })
				if called != tc.ok || tc.ok && err != nil || !tc.ok && !errors.Is(err, snmp.ErrMalformed) {
					t.Errorf("called=%v, error=%v", called, err)
				}
			}
		})
	}
	if _, err = snmp.New(blue.Reader(), snmp.WithDeviceID("sw-2")); !errors.Is(err, snmp.ErrMalformed) {
		t.Errorf("reborrow changed asset identity: %v", err)
	}
}
