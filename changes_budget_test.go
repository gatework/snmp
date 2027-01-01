package snmp_test

import (
	"context"
	"errors"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/gosnmp/gosnmp"

	"github.com/gatework/snmp"
)

func TestChangeMappingBudget(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		version     snmp.Version
		bulk        uint32
		rows, pages int
		c1900       bool
	}{
		{snmp.Version1, 20, 3, 4, false},
		{snmp.Version2c, 1, 3, 4, false},
		{snmp.Version2c, 2, 3, 2, false},
		{snmp.Version2c, 0, 20, 2, false},
		{snmp.Version2c, 20, 3, 4, true},
	} {
		for _, short := range []bool{false, true} {
			t.Run(fmt.Sprintf("v%s/bulk=%d/c1900=%t/short=%t", tc.version, tc.bulk, tc.c1900, short), func(t *testing.T) {
				t.Parallel()
				// One identity, three duplex GETs and a SET. All three
				// walks include the unselected rows and the terminal probe.
				limit := 5 + 3*tc.pages
				if short {
					limit--
				}
				cfg := snmp.Config{Version: tc.version, Target: "127.0.0.1", Community: "fixture", MaxRequests: limit, MaxRepetitions: tc.bulk, AllowWrite: true, Timeout: time.Second}
				cfg.Port = servePortMapping(t, tc.c1900, tc.rows, !short)
				c, err := snmp.Open(t.Context(), cfg)
				if err != nil {
					t.Fatal(err)
				}
				defer c.Close()
				changes := c.Device().Changes()
				p, err := changes.Plan(t.Context(), snmp.SetPortDuplex(42, snmp.FullDuplex))
				if err != nil {
					t.Fatal(c.Device().Profile(), err)
				}
				a := snmp.Approval{Digest: p.Digest(), Reference: "test"}
				out, err := changes.Execute(t.Context(), p, a, func(context.Context, snmp.Plan, snmp.Approval) error { return nil })
				if short {
					if !errors.Is(err, snmp.ErrBudgetExceeded) || out.Final != snmp.ChangePending || out.NeedsReconciliation || len(out.Steps) != 1 || out.Steps[0].Attempted {
						t.Fatal("budget rejection after transmission", out, err)
					}
				} else if err != nil || out.Final != snmp.ChangeVerified {
					t.Fatal("exact budget rejected", out, err)
				}
			})
		}
	}
}

func servePortMapping(t *testing.T, c1900 bool, count int, wantSet bool) uint16 {
	t.Helper()
	column := func(symbol snmp.Symbol) string {
		t.Helper()
		root, err := snmp.DefaultCatalog().Resolve(symbol)
		if err != nil {
			t.Fatal(err)
		}
		return "." + string(root)
	}
	desc := "Cisco C2950"
	root := column("CISCO-C2900-MIB::c2900PortIfIndex")
	duplex := column("CISCO-C2900-MIB::c2900PortDuplexState") + ".1.1"
	prefix := root + ".1."
	if c1900 {
		desc = "Cisco Catalyst 1900"
		root = column("STAND-ALONE-ETHERNET-SWITCH-MIB::swPortIfIndex")
		duplex = column("STAND-ALONE-ETHERNET-SWITCH-MIB::swPortFullDuplex") + ".1"
		prefix = root + "."
	}
	gets := map[string]gosnmp.SnmpPDU{
		".1.3.6.1.2.1.1.1.0": {Type: gosnmp.OctetString, Value: []byte(desc)},
		".1.3.6.1.2.1.1.2.0": {Type: gosnmp.ObjectIdentifier, Value: ".1.3.6.1.4.1.9.9999.1"},
		".1.3.6.1.2.1.1.7.0": {Type: gosnmp.Integer, Value: 2},
		duplex:               {Type: gosnmp.Integer, Value: 2},
	}
	cursor := map[string]int{root: 0}
	var rows []gosnmp.SnmpPDU
	for i := range count {
		name := fmt.Sprintf("%s%d", prefix, i+1)
		rows = append(rows, gosnmp.SnmpPDU{Name: name, Type: gosnmp.Integer, Value: 42 + i})
		cursor[name] = i + 1
	}
	rows = append(rows, gosnmp.SnmpPDU{Name: ".1.3.6.1.4.1.32473.1", Type: gosnmp.Integer, Value: 0})
	server, port := loopback(t)
	done := make(chan struct{})
	go func() {
		defer close(done)
		codec := new(gosnmp.GoSNMP)
		sent := false
		for {
			var buf [4096]byte
			n, addr, err := server.ReadFromUDP(buf[:])
			if errors.Is(err, net.ErrClosed) {
				if sent != wantSet {
					t.Errorf("SET observed=%t, want %t", sent, wantSet)
				}
				return
			}
			if err != nil {
				t.Error(err)
				return
			}
			q, err := codec.SnmpDecodePacket(buf[:n])
			if err != nil || len(q.Variables) != 1 {
				t.Error("unexpected request", err)
				return
			}
			oid := q.Variables[0].Name
			switch q.PDUType {
			case gosnmp.GetRequest:
				v, ok := gets[oid]
				if !ok {
					t.Error("unexpected GET", oid)
					return
				}
				v.Name = oid
				q.Variables = []gosnmp.SnmpPDU{v}
			case gosnmp.GetBulkRequest, gosnmp.GetNextRequest:
				pos, ok := cursor[oid]
				if !ok || (q.PDUType == gosnmp.GetNextRequest) != (q.Version == gosnmp.Version1 || c1900) {
					t.Error("unexpected walk", oid, q.PDUType)
					return
				}
				q.Variables = rows[pos:min(pos+max(1, int(q.MaxRepetitions)), len(rows))]
			case gosnmp.SetRequest:
				if sent || !wantSet || oid != duplex {
					t.Error("unexpected SET", oid)
					return
				}
				sent = true
				gets[duplex] = q.Variables[0]
			case gosnmp.Sequence, gosnmp.GetResponse, gosnmp.Trap, gosnmp.InformRequest, gosnmp.SNMPv2Trap, gosnmp.Report:
				t.Error("unexpected PDU", q.PDUType)
				return
			}
			q.PDUType = gosnmp.GetResponse
			q.MaxRepetitions = 0
			data, err := q.MarshalMsg()
			if err != nil {
				t.Error(err)
				return
			}
			if _, err = server.WriteToUDP(data, addr); err != nil {
				t.Error(err)
				return
			}
		}
	}()
	t.Cleanup(func() { server.Close(); <-done })
	return port
}
