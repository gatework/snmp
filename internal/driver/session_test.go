package driver_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/gosnmp/gosnmp"

	snmp "github.com/gatework/snmp/internal/driver"
)

func TestDial_Configuration(t *testing.T) {
	t.Parallel()
	v3 := snmp.V3Config{Username: "fixture-user", AuthProtocol: "SHA256", AuthPassphrase: "fixture-auth", PrivacyProtocol: "AES", PrivacyPassphrase: "fixture-privacy"}
	testcases := []struct {
		name   string
		config snmp.Config
		want   error
	}{
		{"no community", snmp.Config{}, snmp.ErrMalformed},
		{"unknown version", snmp.Config{Version: "7"}, snmp.ErrUnsupported},
		{"blank context", snmp.Config{Community: "fixture", ContextID: "  "}, snmp.ErrMalformed},
		{"padded context", snmp.Config{Community: "fixture", ContextID: " blue"}, snmp.ErrMalformed},
		{"long context", snmp.Config{Community: "fixture", ContextID: strings.Repeat("x", 256)}, snmp.ErrMalformed},
		{"control in context", snmp.Config{Community: "fixture", ContextID: "blue\nred"}, snmp.ErrMalformed},
		{"community used as context", snmp.Config{Community: "fixture", ContextID: "fixture"}, snmp.ErrMalformed},
		{"ambiguous v3 context", snmp.Config{Version: snmp.Version3, V3: v3, ContextID: "blue"}, snmp.ErrMalformed},
		{"negative timeout", snmp.Config{Community: "fixture", Timeout: -1}, snmp.ErrMalformed},
		{"negative rows", snmp.Config{Community: "fixture", MaxRows: -1}, snmp.ErrMalformed},
		{"negative bytes", snmp.Config{Community: "fixture", MaxBytes: -1}, snmp.ErrMalformed},
		{"mixed version", snmp.Config{Version: snmp.Version1, Community: "fixture", V3: v3}, snmp.ErrMalformed},
		{"mixed community", snmp.Config{Version: snmp.Version3, Community: "fixture", V3: v3}, snmp.ErrMalformed},
		{"unselected protocol", snmp.Config{Version: snmp.Version3, V3: snmp.V3Config{Username: "u", AuthPassphrase: "fixture-auth"}}, snmp.ErrMalformed},
		{"unknown auth", snmp.Config{Version: snmp.Version3, V3: snmp.V3Config{Username: "u", AuthProtocol: "unknown"}}, snmp.ErrUnsupported},
		{"unknown privacy", snmp.Config{Version: snmp.Version3, V3: snmp.V3Config{Username: "u", PrivacyProtocol: "unknown"}}, snmp.ErrUnsupported},
		{"privacy without auth", snmp.Config{Version: snmp.Version3, V3: snmp.V3Config{Username: "u", PrivacyProtocol: "AES", PrivacyPassphrase: "fixture-privacy"}}, snmp.ErrMalformed},
		{"short passphrase", snmp.Config{Version: snmp.Version3, V3: snmp.V3Config{Username: "u", AuthProtocol: "SHA256", AuthPassphrase: "short"}}, snmp.ErrMalformed},
	}
	for _, tc := range testcases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cfg := tc.config
			cfg.Target = "127.0.0.1"
			client, err := snmp.Dial(t.Context(), cfg)
			if client != nil {
				client.Close()
				t.Fatal("accepted invalid configuration")
			}
			if !errors.Is(err, tc.want) || strings.Contains(err.Error(), "fixture") {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
		})
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := snmp.Dial(ctx, snmp.Config{Target: "127.0.0.1", Community: "fixture"}); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	config := snmp.Config{Community: "fixture-community", V3: v3}
	for _, v := range []any{config, v3, &config, &v3} {
		data, err := json.Marshal(v)
		if err != nil || strings.Contains(string(data), "fixture") || strings.Contains(fmt.Sprintf("%v %+v %#v", v, v, v), "fixture") {
			t.Fatal("configuration included a secret")
		}
	}
}

func TestWrap_Ownership(t *testing.T) {
	t.Parallel()
	if _, err := snmp.Wrap(nil, 1); !errors.Is(err, snmp.ErrMalformed) {
		t.Fatal(err)
	}
	conn, port := loopback(t)
	defer conn.Close()
	session := &gosnmp.GoSNMP{Target: "127.0.0.1", Port: port, Version: gosnmp.Version2c, Community: "fixture", Timeout: time.Second, Context: t.Context()}
	if err := session.Connect(); err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	orig := session.Conn
	if _, err := snmp.Wrap(session, 0); !errors.Is(err, snmp.ErrMalformed) {
		t.Fatal(err)
	}
	client, err := snmp.Wrap(session, 10)
	if err != nil {
		t.Fatal(err)
	}
	if err = client.Close(); err != nil {
		t.Fatal(err)
	}
	if err = client.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err = client.System(t.Context()); !errors.Is(err, snmp.ErrClosed) {
		t.Fatal(err)
	}
	if session.Conn != orig || orig.SetDeadline(time.Time{}) != nil {
		t.Fatal("borrowed session closed")
	}
}

func TestDial_Budget(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name  string
		bytes int64
		want  snmp.State
	}{
		{"request limit", 0, snmp.Present},
		{"byte limit", 1, snmp.Unknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			conn, port := loopback(t)
			defer conn.Close()
			client, err := snmp.Dial(t.Context(), snmp.Config{Target: "127.0.0.1", Port: port, Community: "fixture", Timeout: time.Second, MaxRequests: 1, MaxBytes: tc.bytes})
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			for range 2 {
				server := make(chan error, 1)
				go func() { server <- serveSystem(conn, &gosnmp.GoSNMP{Version: gosnmp.Version2c}, 1) }()
				v, readErr := client.System(t.Context())
				if e := <-server; e != nil {
					t.Fatal(e)
				}
				if !errors.Is(readErr, snmp.ErrBudgetExceeded) || !errors.Is(readErr, snmp.ErrIncomplete) || v.Completion != snmp.Partial || v.Data.Description.State != tc.want {
					t.Fatal(v, readErr)
				}
			}
		})
	}
}

const engine = "fixture-engine"

func TestDial_V3Loopback(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		flags   gosnmp.SnmpV3MsgFlags
		auth    gosnmp.SnmpV3AuthProtocol
		privacy gosnmp.SnmpV3PrivProtocol
	}{
		{"noAuthNoPriv", gosnmp.NoAuthNoPriv, gosnmp.NoAuth, gosnmp.NoPriv},
		{"authNoPriv", gosnmp.AuthNoPriv, gosnmp.SHA256, gosnmp.NoPriv},
		{"authPriv", gosnmp.AuthPriv, gosnmp.SHA256, gosnmp.AES},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			conn, port := loopback(t)
			defer conn.Close()
			v3 := snmp.V3Config{Username: "fixture", ContextName: "blue"}
			if tc.auth != gosnmp.NoAuth {
				v3.AuthProtocol = "SHA256"
				v3.AuthPassphrase = "fixture-auth"
			}
			if tc.privacy != gosnmp.NoPriv {
				v3.PrivacyProtocol = "AES"
				v3.PrivacyPassphrase = "fixture-privacy"
			}
			usm := &gosnmp.UsmSecurityParameters{
				AuthoritativeEngineID: engine, AuthoritativeEngineBoots: 1, AuthoritativeEngineTime: 42,
				UserName: v3.Username, AuthenticationProtocol: tc.auth, AuthenticationPassphrase: v3.AuthPassphrase,
				PrivacyProtocol: tc.privacy, PrivacyPassphrase: v3.PrivacyPassphrase,
			}
			if err := usm.InitSecurityKeys(); err != nil {
				t.Fatal(err)
			}
			codec := &gosnmp.GoSNMP{Version: gosnmp.Version3, SecurityModel: gosnmp.UserSecurityModel, SecurityParameters: usm, MsgFlags: tc.flags, ContextName: v3.ContextName, ContextEngineID: engine}
			client, err := snmp.Dial(t.Context(), snmp.Config{Target: "127.0.0.1", Port: port, Timeout: time.Second, Version: snmp.Version3, V3: v3, MaxRequests: 6})
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			server := make(chan error, 1)
			go func() { server <- serveSystem(conn, codec, 6) }()
			s, readErr := client.System(t.Context())
			if err := <-server; err != nil {
				t.Fatalf("server: %v, client: %v", err, readErr)
			}
			if readErr != nil || s.Completion != snmp.Complete || s.Data.Name.Value != "lab" || s.Data.UptimeTicks.Value != 42 || s.Data.Services.Value != 6 {
				t.Fatal(s, readErr)
			}
		})
	}
}

func loopback(t *testing.T) (*net.UDPConn, uint16) {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	addr, ok := conn.LocalAddr().(*net.UDPAddr)
	if !ok {
		conn.Close()
		t.Fatal("expected UDP")
	}
	return conn, uint16(addr.Port)
}

func serveSystem(conn *net.UDPConn, codec *gosnmp.GoSNMP, count int) error {
	for i := range count {
		buf := make([]byte, 4096)
		if err := conn.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
			return err
		}
		n, addr, err := conn.ReadFromUDP(buf)
		if err != nil {
			return err
		}
		q, err := codec.SnmpDecodePacket(buf[:n])
		if err != nil {
			return err
		}
		if q.Version != codec.Version || q.PDUType != gosnmp.GetRequest {
			return fmt.Errorf("unexpected PDU")
		}
		p := codec.MkSnmpPacket(gosnmp.GetResponse, nil, 0, 0)
		p.Community = q.Community
		p.MsgID = q.MsgID
		p.RequestID = q.RequestID
		p.MsgFlags = codec.MsgFlags & gosnmp.AuthPriv
		if i == 0 && codec.Version == gosnmp.Version3 {
			if len(q.Variables) != 0 {
				return fmt.Errorf("expected v3 discovery")
			}
			p.PDUType = gosnmp.Report
			p.MsgFlags = gosnmp.NoAuthNoPriv
			p.SecurityParameters = &gosnmp.UsmSecurityParameters{AuthoritativeEngineID: engine, AuthoritativeEngineBoots: 1, AuthoritativeEngineTime: 42}
			p.Variables = []gosnmp.SnmpPDU{{Name: ".1.3.6.1.6.3.15.1.1.4.0", Type: gosnmp.Counter32, Value: uint32(1)}}
		} else {
			if len(q.Variables) != 1 || q.MsgFlags&gosnmp.AuthPriv != p.MsgFlags || q.ContextName != codec.ContextName || q.ContextEngineID != codec.ContextEngineID {
				return fmt.Errorf("wrong scope or level")
			}
			data := q.Variables[0]
			switch data.Name {
			case ".1.3.6.1.2.1.1.1.0", ".1.3.6.1.2.1.1.5.0":
				data.Type, data.Value = gosnmp.OctetString, []byte("lab")
			case ".1.3.6.1.2.1.1.2.0":
				data.Type, data.Value = gosnmp.ObjectIdentifier, ".1.3.6.1.4.1.9"
			case ".1.3.6.1.2.1.1.3.0":
				data.Type, data.Value = gosnmp.TimeTicks, uint32(42)
			case ".1.3.6.1.2.1.1.7.0":
				data.Type, data.Value = gosnmp.Integer, 6
			default:
				return fmt.Errorf("unexpected OID")
			}
			p.Variables = []gosnmp.SnmpPDU{data}
			if codec.Version == gosnmp.Version3 {
				if err := codec.SecurityParameters.InitPacket(p); err != nil {
					return err
				}
			}
		}
		wire, err := p.MarshalMsg()
		if err != nil {
			return err
		}
		if _, err = conn.WriteToUDP(wire, addr); err != nil {
			return err
		}
	}
	return nil
}

func TestBorrowedDialBudget(t *testing.T) {
	t.Parallel()
	socket, port := loopback(t)
	defer socket.Close()
	source, err := snmp.Dial(t.Context(), snmp.Config{
		Target: "127.0.0.1", Port: port, Community: "fixture", Timeout: time.Second, MaxRequests: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer source.Close()
	parent, err := snmp.New(source.Reader())
	if err != nil {
		t.Fatal(err)
	}
	defer parent.Close()
	child, err := parent.Scoped(source.Reader(), snmp.Version2c, "blue", "blue")
	if err != nil {
		t.Fatal(err)
	}
	defer child.Close()
	for range 2 {
		server := make(chan error, 1)
		go func() { server <- serveSystem(socket, &gosnmp.GoSNMP{Version: gosnmp.Version2c}, 1) }()
		v, readErr := child.System(t.Context())
		if e := <-server; e != nil {
			t.Fatal(e)
		}
		if !errors.Is(readErr, snmp.ErrBudgetExceeded) || errors.Is(readErr, snmp.ErrTransport) ||
			v.Completion != snmp.Partial || v.Data.Description.State != snmp.Present {
			t.Fatalf("borrow reset operation limits: %+v, %v", v, readErr)
		}
	}
}

func TestFreshSharesWireBudget(t *testing.T) {
	t.Parallel()
	socket, port := loopback(t)
	defer socket.Close()
	owner, err := snmp.Dial(t.Context(), snmp.Config{
		Target: "127.0.0.1", Port: port, Community: "fixture", Timeout: time.Second, MaxRequests: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close()
	scoped, err := owner.Scoped(owner.Reader(), snmp.Version2c, "blue", "blue")
	if err != nil {
		t.Fatal(err)
	}
	defer scoped.Close()
	ctx, cancel := context.WithCancel(t.Context())
	op := scoped.Begin(ctx)
	cancel()
	server := make(chan error, 1)
	go func() { server <- serveSystem(socket, &gosnmp.GoSNMP{Version: gosnmp.Version2c}, 1) }()
	const oid = "1.3.6.1.2.1.1.5.0"
	for range 2 {
		got, err := op.Read(t.Context(), oid)
		if err != nil || string(got.Bytes) != "lab" {
			t.Fatal(got, err)
		}
	}
	if err := <-server; err != nil {
		t.Fatal(err)
	}
	if _, err := op.Fresh().Read(t.Context(), oid); !errors.Is(err, snmp.ErrBudgetExceeded) {
		t.Fatal("fresh read received another budget", err)
	}
}

func TestCollectionBudgetAcrossReaders(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name     string
		requests int
		bytes    int64
	}{
		{"requests", 1, 0},
		{"bytes", 4, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			socket, port := loopback(t)
			defer socket.Close()
			dial := func(requests int, received int64) *snmp.Client {
				client, err := snmp.Dial(t.Context(), snmp.Config{
					Target: "127.0.0.1", Port: port, Community: "fixture", Timeout: 250 * time.Millisecond, MaxRequests: requests, MaxBytes: received,
				})
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() {
					if err := client.Close(); err != nil {
						t.Error(err)
					}
				})
				return client
			}
			parent, source := dial(tc.requests, tc.bytes), dial(5, 0)
			child, err := parent.Scoped(source.Reader(), snmp.Version2c, "blue", "blue")
			if err != nil {
				t.Fatal(err)
			}
			defer child.Close()
			const oid = "1.3.6.1.2.1.1.5.0"
			for range 2 {
				ctx := parent.Collection(t.Context())
				server := make(chan error, 1)
				go func() { server <- serveSystem(socket, &gosnmp.GoSNMP{Version: gosnmp.Version2c}, 1) }()
				op := child.Begin(ctx)
				_, err := op.Read(t.Context(), oid)
				if e := <-server; e != nil {
					t.Fatal(e)
				}
				if tc.bytes == 0 && err != nil || tc.bytes != 0 && !errors.Is(err, snmp.ErrBudgetExceeded) {
					t.Fatal(err)
				}
				for _, r := range []snmp.Reader{parent.Reader(), op.Fresh()} {
					if _, err = r.Read(ctx, oid); !errors.Is(err, snmp.ErrBudgetExceeded) || errors.Is(err, snmp.ErrTransport) {
						t.Fatalf("reader got another budget: %v", err)
					}
				}
			}
		})
	}
}
