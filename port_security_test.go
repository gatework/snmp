package snmp_test

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/gatework/snmp"
)

func ciscoAccessView(t *testing.T) *snmp.Client {
	t.Helper()
	const auth snmp.OID = "1.3.6.1.4.1.9.9.656.1.4.1.1.14"
	const disabled snmp.OID = "1.3.6.1.4.1.9.9.548.1.3.1.1.2"
	const enabled snmp.OID = "1.3.6.1.4.1.9.9.315.1.2.1.1.1"
	rows := []snmp.VarBind{
		{OID: "1.3.6.1.2.1.1.1.0", Value: octets("Cisco IOS C3550")},
		{OID: "1.3.6.1.2.1.1.2.0", Value: snmp.Value{Kind: snmp.ObjectID, OID: "1.3.6.1.4.1.9.1.366"}},
		{OID: "1.3.6.1.2.1.1.3.0", Value: snmp.Value{Kind: snmp.Unsigned, Uint: 42}},
		{OID: "1.3.6.1.2.1.1.5.0", Value: octets("edge")},
		{OID: "1.3.6.1.2.1.1.7.0", Value: integer(6)},
		{OID: auth + ".4.42.43", Value: integer(23)},
		{OID: auth + ".4.44.45", Value: integer(7)},
		{OID: auth + ".4.46.47", Value: integer(23)},
		{OID: auth + ".7.22", Value: integer(0)},
		{OID: disabled + ".4.0", Value: integer(2)},
		{OID: disabled + ".4.33", Value: integer(9)},
	}
	scopes := map[snmp.OID]snmp.Completion{"1.3.6.1.4.1.9.9.656.1.4.1.1.2": snmp.Complete, "1.3.6.1.4.1.9.9.656.1.4.1.1.5": snmp.Complete, auth: snmp.Complete, disabled: snmp.Complete, enabled: snmp.Complete}
	r, err := snmp.NewReplay(rows, scopes, time.Unix(730, 0))
	if err != nil {
		t.Fatal(err)
	}
	return openClient(t, r)
}

func TestPortSecurityPublishedView(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	c := ciscoAccessView(t)
	first := c.Device().Ports()
	d, err := c.Discover(ctx)
	if err != nil {
		t.Fatal(err)
	}
	p := d.Ports()
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err = c.Discover(canceled); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	for _, std := range []snmp.Ports{first, c.Device().Ports()} {
		if _, err = std.Security(ctx); !errors.Is(err, snmp.ErrUnsupported) {
			t.Fatal(err)
		}
		if _, err = std.AuthorizedVLANs(ctx); !errors.Is(err, snmp.ErrUnsupported) {
			t.Fatal(err)
		}
		if _, err = std.ErrorDisabled(ctx); !errors.Is(err, snmp.ErrUnsupported) {
			t.Fatal(err)
		}
	}
	vlans, err := p.AuthorizedVLANs(ctx)
	if err != nil || vlans.Completion != snmp.Complete || !vlans.ObservedAt.Equal(time.Unix(730, 0)) || len(vlans.Data) != 1 || vlans.Data[0].Interface != 4 || !slices.Equal(vlans.Data[0].VLANs, []snmp.VLANIndex{7, 23}) {
		t.Fatal(d.Profile(), vlans, err)
	}
	disabled, err := p.ErrorDisabled(ctx)
	if err != nil || disabled.Completion != snmp.Complete || len(disabled.Data) != 2 {
		t.Fatal(disabled, err)
	}
	whole, one := disabled.Data[0], disabled.Data[1]
	if whole.Interface != 4 || whole.VLAN != 0 || whole.Cause.Value != "bpduGuard" || one.Interface != 4 || one.VLAN != 33 || one.CauseID.Value != 9 || one.Cause.Value != "portSecurityViolation" {
		t.Fatal(disabled)
	}
	empty, err := p.Security(ctx)
	if err != nil || empty.Completion != snmp.Complete || len(empty.Data) != 0 {
		t.Fatal(empty, err)
	}
	if err = c.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err = p.Security(ctx); !errors.Is(err, snmp.ErrClosed) {
		t.Fatal(err)
	}
	if _, err = p.AuthorizedVLANs(ctx); !errors.Is(err, snmp.ErrClosed) {
		t.Fatal(err)
	}
	if _, err = p.ErrorDisabled(ctx); !errors.Is(err, snmp.ErrClosed) {
		t.Fatal(err)
	}
}

func TestPortSecurityCanceled(t *testing.T) {
	t.Parallel()
	c := ciscoAccessView(t)
	d, err := c.Discover(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	p := d.Ports()
	if _, err = p.AuthorizedVLANs(ctx); !errors.Is(err, context.Canceled) {
		t.Error(err)
	}
	if _, err = p.Security(ctx); !errors.Is(err, context.Canceled) {
		t.Error(err)
	}
	if _, err = p.ErrorDisabled(ctx); !errors.Is(err, context.Canceled) {
		t.Error(err)
	}
}
