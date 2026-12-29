package protocol

import (
	"context"
	"errors"
	"fmt"
	"net"
	"reflect"
	"testing"
	"time"

	"github.com/gosnmp/gosnmp"

	"github.com/gatework/snmp/internal/model"
)

const root model.OID = "1.3.6.1.2.1.2.2.1.1"

func response(p ...gosnmp.SnmpPDU) *gosnmp.SnmpPacket {
	return &gosnmp.SnmpPacket{PDUType: gosnmp.GetResponse, Variables: p}
}
func num(n int) gosnmp.SnmpPDU {
	return gosnmp.SnmpPDU{Name: fmt.Sprintf(".%s.%d", root, n), Type: gosnmp.Integer, Value: n}
}
func script(t *testing.T, packets ...*gosnmp.SnmpPacket) *Reader {
	t.Helper()
	return &Reader{limit: 10, bulk: 20, request: func(ctx context.Context, op gosnmp.PDUType, o model.OID, n uint32) (*gosnmp.SnmpPacket, error) {
		if len(packets) == 0 {
			t.Fatal("unexpected call")
		}
		pkt := packets[0]
		packets = packets[1:]
		return pkt, nil
	}}
}
func TestWalkStatements(t *testing.T) {
	end := gosnmp.SnmpPDU{Type: gosnmp.EndOfMibView}
	for _, tc := range []struct {
		label  string
		p      *gosnmp.SnmpPacket
		limit  int
		status model.Completion
		rows   int
	}{
		{"end", response(num(2), num(10), end), 2, model.Complete, 2},
		{"repeat", response(num(2), num(2)), 2, model.Partial, 1},
		{"decrease", response(num(10), num(2)), 3, model.Partial, 1},
		{"empty", response(end), 1, model.Complete, 0},
		{"no-response", response(), 1, model.Partial, 0},
		{"short", response(num(2), num(10)), 1, model.Partial, 1},
		{"unsupported", response(gosnmp.SnmpPDU{Type: gosnmp.NoSuchObject}), 1, model.Unsupported, 0},
		{"unconfirmed", response(gosnmp.SnmpPDU{Type: gosnmp.NoSuchInstance}), 1, model.Partial, 0},
		{"exception", response(num(2), gosnmp.SnmpPDU{Type: gosnmp.NoSuchInstance}), 1, model.Partial, 1},
		{"prefix", response(gosnmp.SnmpPDU{Name: string(root) + "0.2"}), 1, model.Complete, 0},
		{"err", nil, 1, model.Partial, 0},
		{"bad", response(gosnmp.SnmpPDU{Name: "a"}), 1, model.Partial, 0},
	} {
		t.Run(tc.label, func(t *testing.T) {
			r := script(t, tc.p)
			r.limit = tc.limit
			count := 0
			st, e := r.Walk(t.Context(), root, func(model.Index, model.Value) error { count++; return nil })
			if count != tc.rows || st.Completion != tc.status || (e == nil) != (tc.status == model.Complete) {
				t.Fatal(st, e, count)
			}
		})
	}
}
func TestBackoff(t *testing.T) {
	var steps []uint32
	r := &Reader{limit: 10, bulk: 20}
	r.request = func(ctx context.Context, op gosnmp.PDUType, oid model.OID, n uint32) (*gosnmp.SnmpPacket, error) {
		steps = append(steps, n)
		if n == 0 && op == gosnmp.GetNextRequest {
			return response(gosnmp.SnmpPDU{Type: gosnmp.EndOfMibView}), nil
		}
		if len(steps) > 4 {
			t.Fatal("no fallback")
		}
		p := response()
		p.Error = gosnmp.TooBig
		return p, nil
	}
	st, e := r.Walk(t.Context(), root, func(model.Index, model.Value) error { return nil })
	if e != nil || st.Completion != model.Complete || !reflect.DeepEqual(steps, []uint32{20, 10, 5, 0}) {
		t.Fatal(st, e, steps)
	}
}
func TestScalarExceptions(t *testing.T) {
	for _, p := range []*gosnmp.SnmpPacket{nil, response(), response(num(2)), response(gosnmp.SnmpPDU{Type: gosnmp.Null, Name: string(root)}), {PDUType: gosnmp.GetResponse, Error: gosnmp.GenErr}} {
		_, e := script(t, p).Read(t.Context(), root)
		if e == nil {
			t.Fatal(p)
		}
	}
	for _, tag := range []gosnmp.Asn1BER{gosnmp.NoSuchObject, gosnmp.NoSuchInstance} {
		v, e := script(t, response(gosnmp.SnmpPDU{Type: tag, Name: string(root)})).Read(t.Context(), root)
		if !errors.Is(e, model.ErrMissing) || v.BERType != uint8(tag) || NoSuchObject(v) != (tag == gosnmp.NoSuchObject) {
			t.Fatal(v, e)
		}
	}
	if _, e := Wrap(nil, 1); e == nil {
		t.Fatal("expected input error")
	}
}
func TestStop(t *testing.T) {
	r := script(t, response(num(1)))
	sentinel := errors.New("stop")
	st, err := r.Walk(t.Context(), root, func(model.Index, model.Value) error { return sentinel })
	if st.Completion != model.Partial || !errors.Is(err, sentinel) {
		t.Fatal(st, err)
	}
}

// Exercise the real GoSNMP codec, Get, GetNext and GetBulk methods. Only a
// synthetic UDP peer on the loopback interface is used.
func TestLoopback(t *testing.T) {
	for _, version := range []gosnmp.SnmpVersion{gosnmp.Version1, gosnmp.Version2c} {
		t.Run(fmt.Sprint(version), func(t *testing.T) {
			conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			server := make(chan error, 1)
			go func() { server <- serveMock(conn, version) }()
			client := &gosnmp.GoSNMP{Target: "127.0.0.1", Port: uint16(conn.LocalAddr().(*net.UDPAddr).Port), Version: version, Community: "fixture", Timeout: 2 * time.Second}
			if err = client.Connect(); err != nil {
				t.Fatal(err)
			}
			defer client.Conn.Close()
			saved := client.Context
			r, err := Wrap(client, 10)
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			if _, err = r.Read(ctx, root); !errors.Is(err, context.Canceled) {
				t.Fatal(err)
			}
			v, err := r.Read(t.Context(), "1.3.6.1.2.1.1.5.0")
			if err != nil || string(v.Bytes) != "lab" {
				t.Fatal(v, err)
			}
			rows := map[model.Index]model.Value{}
			col, e := r.Walk(t.Context(), root, func(idx model.Index, v model.Value) error { rows[idx] = v; return nil })
			if e != nil || col.Completion != model.Complete || len(rows) != 1 || rows["2"].Int != 2 || client.Context != saved {
				t.Fatal(col, e)
			}
			if e = <-server; e != nil {
				t.Fatal(e)
			}
		})
	}
}
func serveMock(c *net.UDPConn, version gosnmp.SnmpVersion) error {
	codec := &gosnmp.GoSNMP{Version: version}
	for i := range 3 {
		buf := make([]byte, 4096)
		if err := c.SetReadDeadline(time.Now().Add(4 * time.Second)); err != nil {
			return err
		}
		n, addr, e := c.ReadFromUDP(buf)
		if e != nil {
			return e
		}
		q, e := codec.SnmpDecodePacket(buf[:n])
		if e != nil {
			return e
		}
		resp := response()
		resp.Version = version
		resp.Community = q.Community
		resp.RequestID = q.RequestID
		if i == 0 {
			if q.PDUType != gosnmp.GetRequest {
				return fmt.Errorf("expected GET")
			}
			resp.Variables = []gosnmp.SnmpPDU{{Name: q.Variables[0].Name, Type: gosnmp.OctetString, Value: []byte("lab")}}
		} else {
			want := gosnmp.GetBulkRequest
			if version == gosnmp.Version1 {
				want = gosnmp.GetNextRequest
			}
			if q.PDUType != want {
				return fmt.Errorf("unexpected PDU: %v", q.PDUType)
			}
			p := num(2)
			if i == 2 {
				p.Name = ".1.3.6.1.2.1.2.2.1.2.2"
			}
			resp.Variables = []gosnmp.SnmpPDU{p}
		}
		wire, e := resp.MarshalMsg()
		if e != nil {
			return e
		}
		if _, e = c.WriteToUDP(wire, addr); e != nil {
			return e
		}
	}
	return nil
}
