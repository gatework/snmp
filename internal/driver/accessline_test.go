package driver

import (
	"errors"
	"math"
	"net/netip"
	"testing"
	"time"
)

func accessReplay(t *testing.T, profile, description string, values []VarBind, coverage map[OID]Completion) *Client {
	t.Helper()
	id := OID("1.3.6.1.4.1.664.999")
	if profile == "docsiscm" {
		id = "1.3.6.1.4.1.999999.1"
	}
	records := []VarBind{
		{OID: "1.3.6.1.2.1.1.1.0", Value: Value{Kind: Octets, Bytes: []byte(description)}},
		{OID: "1.3.6.1.2.1.1.2.0", Value: Value{Kind: ObjectID, OID: id}},
		{OID: "1.3.6.1.2.1.1.3.0", Value: Value{Kind: Unsigned, Uint: 400}},
		{OID: "1.3.6.1.2.1.1.5.0", Value: Value{Kind: Octets, Bytes: []byte("lab")}},
		{OID: "1.3.6.1.2.1.1.7.0", Value: Value{Kind: Integer, Int: 2}},
	}
	records = append(records, values...)
	replay, err := NewReplay(records, coverage, time.Unix(42, 0))
	if err != nil {
		t.Fatal(err)
	}
	c, err := New(replay)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	if _, e := c.ADSLChannels(t.Context()); !errors.Is(e, ErrUnsupported) {
		t.Fatal("ADSL not gated", e)
	}
	if _, e := c.DOCSISHeadend(t.Context()); !errors.Is(e, ErrUnsupported) {
		t.Fatal("DOCSIS not gated", e)
	}
	if _, e := c.CableModem(t.Context()); !errors.Is(e, ErrUnsupported) {
		t.Fatal("modem not gated", e)
	}
	p, err := c.Discover(t.Context())
	if err != nil || p.Driver != profile {
		t.Fatal(p, err)
	}
	return c
}

func TestADSLChannels(t *testing.T) {
	const profile = "layer2.adtran"
	const central = "1.3.6.1.2.1.10.94.1.1.4.1."
	const remote = "1.3.6.1.2.1.10.94.1.1.5.1."
	scopes := make(map[OID]Completion)
	for _, base := range []string{central, remote} {
		for _, column := range []string{"1", "2", "3", "4"} {
			scopes[OID(base+column)] = Complete
		}
	}
	rows := []VarBind{
		{OID: central + "2.10", Value: Value{Kind: Unsigned, Uint: 15000000}},
		{OID: central + "3.10", Value: Value{Kind: Unsigned, Uint: 10000000}},
		{OID: central + "4.10", Value: Value{Kind: Unsigned, Uint: 256}},
		{OID: remote + "2.2", Value: Value{Kind: Unsigned, Uint: 0}},
		{OID: remote + "1.10", Value: Value{Kind: Unsigned, Uint: 11}},
		{OID: remote + "2.10", Value: Value{Kind: Unsigned, Uint: 1000000}},
	}
	c := accessReplay(t, profile, "Fixture", rows, scopes)
	result, err := c.ADSLChannels(t.Context())
	if err != nil || result.Completion != Complete || len(result.Data) != 2 || !result.ObservedAt.Equal(time.Unix(42, 0)) {
		t.Fatal(result, err)
	}
	x, y := result.Data[0], result.Data[1]
	if x.Index != 2 || x.ATUR.CurrentTxBPS.State != Present || x.ATUR.CurrentTxBPS.Value != 0 || x.ATUC.CurrentTxBPS.State != Absent || y.Index != 10 {
		t.Fatal("missing and zero confused", result)
	}
	if y.ATUC.CurrentTxBPS.Value != 15000000 || y.ATUC.PreviousTxBPS.Value != 10000000 || y.ATUC.CRCBlockBytes.Value != 256 || y.ATUR.InterleaveDelayMS.Value != 11 || y.ATUC.InterleaveDelayMS.State != Absent {
		t.Fatal("incorrect ADSL projection", y)
	}
	scopes[remote+"2"] = Partial
	rows = append(rows, VarBind{OID: central + "2.0", Value: Value{Kind: Integer, Int: 42}}, VarBind{OID: central + "4.2", Value: Value{Kind: Unsigned, Uint: math.MaxUint32 + 1}})
	c = accessReplay(t, profile, "Fixture", rows, scopes)
	result, err = c.ADSLChannels(t.Context())
	if !errors.Is(err, ErrIncomplete) || !errors.Is(err, ErrMalformed) || result.Completion != Partial || len(result.Data) != 2 || result.Data[0].ATUC.CRCBlockBytes.State != Invalid {
		t.Fatal(result, err)
	}
}

func TestDOCSISHeadend(t *testing.T) {
	const profile = "layer2.adtran"
	const legacy = "1.3.6.1.2.1.10.127.1.3.3.1."
	const domain = "1.3.6.1.4.1.4491.2.1.20.1.3.1.7"
	scopes := map[OID]Completion{legacy + "4": Complete, legacy + "5": Complete, legacy + "20": Complete, legacy + "21": Complete, domain: Complete}
	address := netip.MustParseAddr("2001:db8::5")
	rows := []VarBind{
		{OID: legacy + "20.1", Value: Value{Kind: Integer, Int: 1}},
		{OID: legacy + "21.1", Value: Value{Kind: Octets, Bytes: []byte{192, 0, 2, 1}}},
		{OID: legacy + "4.1", Value: Value{Kind: Integer, Int: 0}},
		{OID: legacy + "5.1", Value: Value{Kind: Integer, Int: 100}},
		{OID: legacy + "20.2", Value: Value{Kind: Integer, Int: 4}},
		{OID: legacy + "21.2", Value: Value{Kind: Octets, Bytes: append(address.AsSlice(), 0, 0, 0, 3)}},
		{OID: legacy + "20.3", Value: Value{Kind: Integer, Int: 0}},
		{OID: legacy + "21.3", Value: Value{Kind: Octets}},
		{OID: legacy + "20.4", Value: Value{Kind: Integer, Int: 16}},
		{OID: legacy + "21.4", Value: Value{Kind: Octets, Bytes: []byte("lab.test")}},
		{OID: domain + ".1", Value: Value{Kind: Integer, Int: 7}},
		{OID: domain + ".4294967295", Value: Value{Kind: Integer, Int: 0}},
	}
	c := accessReplay(t, profile, "Fixture", rows, scopes)
	x, err := c.DOCSISHeadend(t.Context())
	if err != nil || x.Completion != Complete || len(x.Data.Modems.Data) != 4 || len(x.Data.Registrations.Data) != 2 {
		t.Fatal(x, err)
	}
	m := x.Data.Modems.Data
	if m[0].Address.Value.String() != "192.0.2.1" || m[0].Downstream.State != Present || m[0].Downstream.Value != 0 || m[0].Upstream.Value != 100 || m[1].Address.Value != address || m[1].Zone != 3 || m[2].Address.State != Absent || m[3].DNSName.Value != "lab.test" {
		t.Fatal(m)
	}
	regs := x.Data.Registrations.Data
	if regs[0].ID != 1 || regs[0].MACDomain.Value != 7 || regs[1].ID != math.MaxUint32 || regs[1].MACDomain.State != Present {
		t.Fatal(regs)
	}
	scopes[domain] = Unsupported
	rows[1].Value.Bytes = []byte{1, 2, 3}
	c = accessReplay(t, profile, "Fixture", rows, scopes)
	x, err = c.DOCSISHeadend(t.Context())
	if !errors.Is(err, ErrMalformed) || x.Completion != Partial || x.Data.Registrations.Completion != Unsupported || x.Data.Modems.Data[0].Address.State != Invalid {
		t.Fatal(x, err)
	}
}

func TestCableModem(t *testing.T) {
	const description = "<<HW_REV: A; VENDOR: Vendor A; BOOTR: X; SW_REV: 1.2; MODEL: M1>>"
	c := accessReplay(t, "docsiscm", description, nil, nil)
	got, err := c.CableModem(t.Context())
	if err != nil || got.Completion != Complete || got.Data.OS != "CM" || got.Data.Vendor != "Vendor A" || got.Data.Version.Value != "1.2" || got.Data.Model.Value != "M1" || !got.ObservedAt.Equal(time.Unix(42, 0)) {
		t.Fatal(got, err)
	}
}
