package driver

import (
	"errors"
	"fmt"
	"math"
	"testing"

	"github.com/gatework/snmp/internal/schema"
)

type linkFixture struct {
	class    string
	bindings []VarBind
	tables   map[OID]Completion
}

func newLinkFixture(class string) *linkFixture {
	return &linkFixture{class: class, tables: make(map[OID]Completion)}
}

func (f *linkFixture) put(t *testing.T, key string, index Index, v Value) {
	t.Helper()
	b, ok := Lookup(f.class, key)
	oid := OID(b.OID)
	if !ok {
		var err error
		oid, err = (schema.Catalog{}).Resolve(Symbol(key))
		if err != nil {
			t.Fatal(key, err)
		}
	}
	if index != "" {
		f.tables[oid] = Complete
		if index == "-" {
			return
		}
		oid += "." + OID(index)
	}
	f.bindings = append(f.bindings, VarBind{OID: oid, Value: v})
}

func (f *linkFixture) client(t *testing.T) *Client {
	t.Helper()
	c := observedClient(t, f.bindings, f.tables)
	c.profile.Store(&Profile{Driver: f.class})
	return c
}

func ligoExample(t *testing.T) *linkFixture {
	t.Helper()
	f := newLinkFixture("layer2.ligowave")
	f.put(t, "description", "", capText("LigoDLB 5-90 v7.6.1"))
	for k, name := range map[Index]string{"410": "ath0", "411": "ath1", "3": "eth0", "9": "eth0.99", "10": "br4095"} {
		f.put(t, "i_description", k, capText(name))
	}
	f.put(t, "i_name", "11", capText("br22"))
	a, b := capText("\x02\x00\x01\x02\x03\x04"), capText("\x02\x00\x01\x02\x03\x05")
	f.put(t, "i_mac", "410", a)
	f.put(t, "i_mac", "411", b)
	f.put(t, "i_mac", "3", a)
	f.put(t, "ligo_wifi_mac", "7", a)
	f.put(t, "ligo_wifi_mac", "10", b)
	f.put(t, "ligo_wifi_channel", "7", capUint(48))
	f.put(t, "ligo_wifi_channel", "10", capUint(36))
	f.put(t, "ligo_wifi_essid", "7", capText("north"))
	f.put(t, "ligo_wifi_essid", "10", capText("south"))
	return f
}

func radioStringIndex(s string) Index {
	k := fmt.Sprint(len(s))
	for _, b := range []byte(s) {
		k += fmt.Sprintf(".%d", b)
	}
	return Index(k)
}

func tachyonExample(t *testing.T) *linkFixture {
	t.Helper()
	f := newLinkFixture("layer3.tachyon")
	f.put(t, "description", "", capText(""))
	f.put(t, "layers", "", Value{Kind: Missing})
	f.put(t, "tachyon_description", "", capText("lab"))
	f.put(t, "tachyon_device_model", "", capText("TNA-301"))
	f.put(t, "tachyon_serial", "", capText("FIXTURE-1"))
	f.put(t, "tachyon_firmware", "", capText("3.4.5"))
	f.put(t, "i_index", "-", Value{})
	f.put(t, "i_name", "-", Value{})
	for k, name := range map[Index]string{"2": "eth0", "3": "eth1", "7": "br-vlan47", "8": "wan.8", "9": "br4095"} {
		f.put(t, "i_description", k, capText(name))
	}
	const mac = "02:AA:00:00:00:04"
	f.put(t, "tachyon_peer_mac", radioStringIndex(mac), capText(mac))
	f.put(t, "tachyon_peer_ifindex", radioStringIndex(mac), capUint(23))
	for i, name := range []string{"eth0", "eth1"} {
		idx := radioStringIndex(name)
		f.put(t, "tachyon_ethernet_ifname", idx, capText(name))
		f.put(t, "tachyon_ethernet_link", idx, capUint(uint64(1-i)))
		f.put(t, "tachyon_ethernet_admin", idx, capUint(uint64(i)))
		f.put(t, "tachyon_ethernet_duplex", idx, capText([]string{"full", "HALF"}[i]))
	}
	f.put(t, "i_up", "2", capUint(2))
	f.put(t, "i_up_admin", "2", capUint(1))
	f.put(t, "i_type", "2", capUint(1))
	f.put(t, "el_duplex", "2", capUint(2))
	f.put(t, "el_index", "2", capUint(2))
	return f
}

func TestRadioLinks(t *testing.T) {
	ctx := t.Context()
	c := observedClient(t, nil, nil)
	if _, err := c.RadioLinks(ctx); !errors.Is(err, ErrUnsupported) {
		t.Fatal(err)
	}
	f := ligoExample(t)
	const idx = "410.2.170.0.0.0.4"
	f.put(t, "ligo_peer_mac", idx, capText("\x02\xaa\x00\x00\x00\x04"))
	f.put(t, "ligo_peer_associated", idx, capUint(1))
	f.put(t, "ligo_peer_rx_bytes", idx, capUint(93))
	f.put(t, "ligo_peer_tx_bytes", idx, capUint(0))
	f.put(t, "ligo_peer_signal", idx, Value{Kind: Integer, Int: -48})
	f.put(t, "ligo_peer_noise", idx, Value{Kind: Integer, Int: -89})
	rows, err := f.client(t).RadioLinks(ctx)
	if err != nil || rows.Completion != Complete || len(rows.Data) != 1 {
		t.Fatal(rows, err)
	}
	link := rows.Data[0]
	if link.Peer.Value.String() != "02:aa:00:00:00:04" || !link.Associated.Value || link.Interface.Value != 410 || link.SignalDBm.Value != -48 || link.NoiseDBm.Value != -89 || link.ReceiveBytes.Value != 93 || link.TransmitBytes.State != Present {
		t.Fatal(link)
	}
	f = tachyonExample(t)
	k := radioStringIndex("02:AA:00:00:00:04")
	for _, name := range []string{"RxPower", "Snr", "LinkDistance", "TxBytes"} {
		f.put(t, tachyonRadio+name, "-", Value{})
	}
	f.put(t, tachyonRadio+"RxBytes", k, capUint(math.MaxUint64))
	rows, err = f.client(t).RadioLinks(ctx)
	if err != nil || rows.Completion != Complete || len(rows.Data) != 1 {
		t.Fatal(rows, err)
	}
	link = rows.Data[0]
	if link.Peer.Value.String() != "02:aa:00:00:00:04" || link.Interface.Value != 23 || link.ReceiveBytes.Value != math.MaxUint64 || link.SNR.State != Absent || link.NoiseDBm.State != Unknown {
		t.Fatal(link)
	}
}

func TestRadioLinkCoverageAndAmbiguousJoins(t *testing.T) {
	ctx := t.Context()
	f := ligoExample(t)
	const k = "4.2.170.0.0.0.4"
	f.put(t, "ligo_peer_mac", k, capText("\x02\xaa\x00\x00\x00\x05"))
	for _, key := range []string{"ligo_peer_rx_bytes", "ligo_peer_tx_bytes", "ligo_peer_signal", "ligo_peer_noise", "ligo_peer_associated"} {
		f.put(t, key, "-", Value{})
	}
	peers, e := f.client(t).RadioLinks(ctx)
	if !errors.Is(e, ErrMalformed) || peers.Completion != Partial || len(peers.Data) != 1 || peers.Data[0].Interface.State != Invalid {
		t.Fatal("MAC disagrees with row suffix", peers, e)
	}
}
