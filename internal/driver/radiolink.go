package driver

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"strings"

	"github.com/gatework/snmp/internal/query"
	"github.com/gatework/snmp/internal/schema"
	"github.com/gatework/snmp/internal/wireless"
)

// RadioLink retains the vendor peer key. The LigoWave remote-node table
// reports signal and noise in dBm. Tachyon reports raw power and SNR values
// without declaring their units. A field outside a device's MIB is Unknown.
type RadioLink = wireless.RadioLink

const (
	ligoRadio             = "LIGO-WIRELESS-MIB::ligoWiRmtNode"
	tachyonRadio          = "TACHYON-MIB::wirelessPeer"
	ligoPeerMAC    Symbol = ligoRadio + "MacAddress"
	tachyonPeerMAC Symbol = tachyonRadio + "Mac"
)

// RadioLinks reads only the peer table selected by the active native driver.
func (c *Client) RadioLinks(ctx context.Context) (Sample[[]RadioLink], error) {
	ctx = c.operation(ctx)
	var columns []Symbol
	switch c.Provider(ctx, "wireless") {
	case "layer2.ligowave":
		columns = []Symbol{ligoPeerMAC, ligoRadio + "Associated", ligoRadio + "TxBytes", ligoRadio + "RxBytes", ligoRadio + "SignalLevel", ligoRadio + "NoiseLevel"}
	case "layer3.tachyon":
		columns = []Symbol{tachyonPeerMAC, tachyonRadio + "VapIfIndex", tachyonRadio + "TxBytes", tachyonRadio + "RxBytes", tachyonRadio + "RxPower", tachyonRadio + "Snr", tachyonRadio + "LinkDistance"}
	default:
		return Sample[[]RadioLink]{Completion: Unsupported}, ErrUnsupported
	}
	t := radioPeerColumns(ctx, c.reader, columns)
	links := make([]RadioLink, 0, len(t.columns[t.primary].Data))
	for _, k := range t.keys() {
		link := RadioLink{Key: k, Source: t.primary}
		if t.primary == ligoPeerMAC {
			ligoLink(&link, t)
		} else {
			tachyonLink(&link, t)
		}
		links = append(links, link)
	}
	return finishProjection(t, links)
}

func radioPeerColumns(ctx context.Context, r Reader, names []Symbol) *projection {
	catalog := schema.ForReader(r)
	t := &projection{reader: r, primary: names[0], columns: make(map[Symbol]Sample[map[Index]Field[Value]])}
	for _, sym := range names {
		col, err := query.ReadColumn(ctx, r, catalog, query.Column[Value]{Symbol: sym, Decode: func(v Value) (Value, error) { return v.Clone(), nil }})
		if errors.Is(err, ErrUnsupported) && col.Completion == Unverified {
			col.Completion = Unsupported
		}
		t.columns[sym] = col
		if err != nil && col.Completion != Unsupported {
			t.issues = append(t.issues, fmt.Errorf("%s: %w", sym, err))
		}
		if sym == t.primary {
			t.observed = col.ObservedAt
			if len(col.Data) == 0 {
				break
			}
		}
		if cause := ctx.Err(); cause != nil {
			if !errors.Is(err, cause) {
				t.issues = append(t.issues, cause)
			}
			break
		}
	}
	return t
}

func ligoLink(r *RadioLink, t *projection) {
	k := r.Key
	r.Peer = cell(t, t.primary, k, MAC)
	parts, err := t.directory().DecodeIndex(t.primary, k)
	if err != nil || len(parts) != 2 || !bytes.Equal(parts[1].Value.Bytes, r.Peer.Value) {
		r.Interface.State = Invalid
		t.invalid(t.primary, k)
	} else if n, e := unsigned32(parts[0].Value); e == nil && portNumber(n) {
		r.Interface = Field[IfIndex]{State: Present, Value: IfIndex(n)}
	} else {
		r.Interface.State = Invalid
		t.invalid(t.primary, k)
	}
	r.Associated = cell(t, ligoRadio+"Associated", k, func(v Value) (bool, error) {
		n, e := unsigned32(v)
		if e != nil || (n != 1 && n != 2) {
			return false, ErrMalformed
		}
		return n == 1, nil
	})
	r.TransmitBytes = cell(t, ligoRadio+"TxBytes", k, radioCounter32)
	r.ReceiveBytes = cell(t, ligoRadio+"RxBytes", k, radioCounter32)
	r.SignalDBm = cell(t, ligoRadio+"SignalLevel", k, capInt32)
	r.NoiseDBm = cell(t, ligoRadio+"NoiseLevel", k, capInt32)
}

func radioCounter32(v Value) (uint64, error) {
	n, err := unsigned32(v)
	return uint64(n), err
}

func tachyonLink(r *RadioLink, t *projection) {
	k := r.Key
	r.Peer = cell(t, t.primary, k, tachyonMAC)
	r.Interface = t.port(tachyonRadio+"VapIfIndex", k)
	if r.Peer.State == Present {
		// wirelessPeerMac is also the table key. A conflicting key must
		// never associate measurements from a different peer.
		parts, err := t.directory().DecodeIndex(t.primary, k)
		if err != nil || len(parts) != 1 {
			t.invalid(t.primary, k)
			r.Peer = Field[net.HardwareAddr]{State: Invalid}
		} else if mac, e := tachyonMAC(parts[0].Value); e != nil || !bytes.Equal(mac, r.Peer.Value) {
			t.invalid(t.primary, k)
			r.Peer = Field[net.HardwareAddr]{State: Invalid}
		} else {
			r.Associated = Field[bool]{State: Present, Value: true}
		}
	}
	r.TransmitBytes = cell(t, tachyonRadio+"TxBytes", k, Uint64)
	r.ReceiveBytes = cell(t, tachyonRadio+"RxBytes", k, Uint64)
	r.ReceivePower = cell(t, tachyonRadio+"RxPower", k, capInt32)
	r.SNR = cell(t, tachyonRadio+"Snr", k, capInt32)
	r.DistanceMeters = cell(t, tachyonRadio+"LinkDistance", k, capInt32)
}

func tachyonMAC(v Value) (net.HardwareAddr, error) {
	if v.Kind != Octets {
		return nil, ErrMalformed
	}
	if len(v.Bytes) == 6 {
		return MAC(v)
	}
	data := strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'f' || r >= 'A' && r <= 'F' || r >= '0' && r <= '9' {
			return r
		}
		return -1
	}, string(v.Bytes))
	if len(data) != 12 {
		return nil, ErrMalformed
	}
	m, err := hex.DecodeString(data)
	if err != nil {
		return nil, ErrMalformed
	}
	return net.HardwareAddr(m), nil
}
