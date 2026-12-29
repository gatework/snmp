package snmp_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/gosnmp/gosnmp"

	snmp "github.com/gatework/snmp"
)

// Exercise the public API end to end, using separate read and write sessions
// and a local test agent. No environment configuration or external I/O.
func TestDial_ApprovedMultiChange(t *testing.T) {
	t.Parallel()
	for _, drop := range []bool{false, true} {
		t.Run(fmt.Sprintf("lost-response=%t", drop), func(t *testing.T) {
			t.Parallel()
			server, port := loopback(t)
			done := make(chan error, 1)
			go func() { done <- serveChanges(server, drop, 2, 1) }()
			defer func() {
				server.Close()
				if err := <-done; err != nil {
					t.Error(err)
				}
			}()
			cfg := snmp.Config{Target: "127.0.0.1", Port: port, Community: "reader-fixture", ContextID: "lab", Timeout: 500 * time.Millisecond, Retries: 2}
			reader, err := snmp.Dial(t.Context(), cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer reader.Close()
			plan, err := reader.Device().Changes().Plan(t.Context(), snmp.SetName("rack-01"), snmp.SetPortAdmin(7, true))
			if err != nil {
				t.Fatal(err)
			}
			if plan.Version() != 4 || plan.CatalogVersion() != reader.Device().Catalog().Version() || len(plan.Requests()) != 2 ||
				plan.Requests()[1] != snmp.SetPortAdmin(7, true).Intent() {
				t.Fatalf("plan mismatch %v", plan)
			}
			data, err := json.Marshal(plan)
			if err != nil || bytes.Contains(data, []byte("reader-fixture")) || plan.Scope() != "lab" {
				t.Fatal("plan leaked session credentials or lost scope", err)
			}
			imported, err := snmp.ParsePlan(data)
			if err != nil {
				t.Fatal(err)
			}
			a := snmp.Approval{Digest: plan.Digest(), Reference: "CR-7"}
			consumed := false
			approve := func(_ context.Context, p snmp.Plan, decision snmp.Approval) error {
				if decision != a || p.Digest() != plan.Digest() || consumed {
					return snmp.ErrApproval
				}
				consumed = true
				return nil
			}
			if _, err = reader.Device().Changes().Execute(t.Context(), imported, a, approve); !errors.Is(err, snmp.ErrUnsupported) || consumed {
				t.Fatal("read-only session attempted change", err)
			}
			cfg.AllowWrite = true
			cfg.Community = "writer-fixture"
			writer, err := snmp.Dial(t.Context(), cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer writer.Close()
			result, err := writer.Device().Changes().Execute(t.Context(), imported, a, approve)
			if (err != nil) != drop || !consumed || len(result.Steps) != 1 || result.Steps[0].State != snmp.ChangeVerified ||
				!result.Steps[0].Attempted || result.Final != snmp.ChangeVerified || result.NeedsReconciliation {
				t.Fatal("expected verified readback and independent transport result", result, err)
			}
			if _, err = writer.Device().Changes().Execute(t.Context(), imported, a, approve); !errors.Is(err, snmp.ErrApproval) {
				t.Fatal("duplicate approval consumed", err)
			}
			result, err = reader.Device().Changes().Verify(t.Context(), imported)
			if err != nil || len(result.Readback) != 2 || len(result.Steps) != 0 || result.Final != snmp.ChangeVerified || result.NeedsReconciliation {
				t.Fatal("reconciliation failed", result, err)
			}
		})
	}
}

func serveChanges(conn *net.UDPConn, drop bool, fields, wantWrites int) error {
	const name = ".1.3.6.1.2.1.1.5.0"
	const admin = ".1.3.6.1.2.1.2.2.1.7.7"
	const identity = ".1.3.6.1.2.1.1.2.0"
	codec := &gosnmp.GoSNMP{Version: gosnmp.Version2c}
	current := map[string]gosnmp.SnmpPDU{
		name:     {Name: name, Type: gosnmp.OctetString, Value: []byte("old")},
		admin:    {Name: admin, Type: gosnmp.Integer, Value: 2},
		identity: {Name: identity, Type: gosnmp.ObjectIdentifier, Value: ".1.3.6.1.4.1.9"},
	}
	writes := 0
	for {
		buf := make([]byte, 4096)
		n, addr, err := conn.ReadFromUDP(buf)
		if errors.Is(err, net.ErrClosed) && writes == wantWrites {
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
		p.Community = q.Community
		p.RequestID = q.RequestID
		switch q.PDUType {
		case gosnmp.GetRequest:
			if len(q.Variables) != 1 {
				return errors.New("unexpected GET cardinality")
			}
			item, ok := current[q.Variables[0].Name]
			if !ok {
				return errors.New("unexpected GET target")
			}
			p.Variables = []gosnmp.SnmpPDU{item}
		case gosnmp.SetRequest:
			writes++
			if writes > wantWrites || q.Community != "writer-fixture" || len(q.Variables) != fields || q.Variables[0].Name != name || fields == 2 && q.Variables[1].Name != admin {
				return errors.New("unexpected SET, retry or split request")
			}
			for _, v := range q.Variables {
				current[v.Name] = v
			}
			if drop {
				continue
			}
			p.Variables = q.Variables
		case gosnmp.Sequence, gosnmp.GetNextRequest, gosnmp.GetResponse, gosnmp.Trap, gosnmp.GetBulkRequest, gosnmp.InformRequest, gosnmp.SNMPv2Trap, gosnmp.Report:
			return errors.New("unexpected PDU")
		default:
			return errors.New("unknown PDU")
		}
		wire, err := p.MarshalMsg()
		if err != nil {
			return err
		}
		if _, err = conn.WriteToUDP(wire, addr); err != nil {
			return err
		}
	}
}

// Recheck reads the identity and the requested fields, Prepare rereads each
// field, then SET takes one request and each readback takes one more.
func TestDial_ChangeReadbackBudget(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ fields, requests, writes int }{
		{1, 3, 0}, {1, 4, 0}, {1, 5, 1},
		{2, 5, 0}, {2, 6, 0}, {2, 7, 0}, {2, 8, 1},
	} {
		t.Run(fmt.Sprintf("fields=%d/requests=%d", tc.fields, tc.requests), func(t *testing.T) {
			t.Parallel()
			server, port := loopback(t)
			done := make(chan error, 1)
			go func() { done <- serveChanges(server, false, tc.fields, tc.writes) }()
			defer func() {
				server.Close()
				if err := <-done; err != nil {
					t.Error(err)
				}
			}()
			cfg := snmp.Config{Target: "127.0.0.1", Port: port, Community: "writer-fixture", ContextID: "lab", Timeout: time.Second, AllowWrite: true, MaxRequests: tc.requests}
			client, err := snmp.Dial(t.Context(), cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			updates := []snmp.Change{snmp.SetName("rack-01"), snmp.SetPortAdmin(7, true)}
			plan, err := client.Device().Changes().Plan(t.Context(), updates[:tc.fields]...)
			if err != nil {
				t.Fatal(err)
			}
			approval := snmp.Approval{Digest: plan.Digest(), Reference: "CR-budget"}
			decision := func(_ context.Context, p snmp.Plan, a snmp.Approval) error {
				if p.Digest() != approval.Digest || a != approval {
					return snmp.ErrApproval
				}
				return nil
			}
			result, err := client.Device().Changes().Execute(t.Context(), plan, approval, decision)
			if len(result.Steps) != 1 {
				t.Fatalf("unexpected steps %+v %v", result, err)
			}
			step := result.Steps[0]
			if tc.writes == 0 {
				if !errors.Is(err, snmp.ErrBudgetExceeded) || errors.Is(err, snmp.ErrChangeUnverified) || step.State != snmp.ChangePending || step.Attempted || len(step.Readback) != 0 || result.Final != snmp.ChangePending || result.NeedsReconciliation {
					t.Fatalf("expected rejection before SET: %+v %v", result, err)
				}
			} else if err != nil || step.State != snmp.ChangeVerified || len(result.Readback) != tc.fields {
				t.Fatalf("expected SET with readback: %+v %v", result, err)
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

func TestParsePlanContext_Cancel(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := snmp.ParsePlanContext(ctx, nil); !errors.Is(err, context.Canceled) || errors.Is(err, snmp.ErrInvalidChange) {
		t.Fatalf("canceled parsing: %v", err)
	}
}
