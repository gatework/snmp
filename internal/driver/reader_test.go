package driver_test

import (
	"context"
	"errors"
	"testing"
	"time"

	snmp "github.com/gatework/snmp/internal/driver"
	"github.com/gatework/snmp/internal/query"
	"github.com/gatework/snmp/internal/schema"
)

type emptyProvider struct{}

func (*emptyProvider) Inventory(context.Context, snmp.Reader) (snmp.Inventory, error) {
	panic("nil provider invoked")
}

func TestClient_Reader(t *testing.T) {
	ctx := t.Context()
	var dir schema.Catalog
	var missing *snmp.Replay
	name := query.Scalar[string]{Symbol: "SNMPv2-MIB::sysName", Decode: snmp.Text}
	col := query.Column[string]{Symbol: "IF-MIB::ifName", Decode: snmp.Text}
	if _, err := query.Get(ctx, missing, dir, name); !errors.Is(err, snmp.ErrMalformed) {
		t.Fatal(err)
	}
	if _, err := query.ReadColumn(ctx, missing, dir, col); !errors.Is(err, snmp.ErrMalformed) {
		t.Fatal(err)
	}
	r, err := snmp.NewReplay([]snmp.VarBind{{OID: "1.3.6.1.2.1.1.5.0", Value: snmp.Value{Kind: snmp.Octets, Bytes: []byte("sample")}}}, nil, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	c, err := snmp.New(r)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Inventory(ctx, (*emptyProvider)(nil)); !errors.Is(err, snmp.ErrUnsupported) {
		t.Fatal(err)
	}
	view := c.Reader()
	if v, err := query.Get(ctx, view, dir, name); err != nil || v.Value != "sample" {
		t.Fatal(v, err)
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := query.Get(ctx, view, dir, name); !errors.Is(err, snmp.ErrClosed) {
		t.Fatal(err)
	}
	if _, err := query.Get(ctx, r, dir, name); err != nil {
		t.Fatal("closing a borrowed view retired the input reader", err)
	}
}
