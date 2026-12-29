package driver

import (
	"context"
	"errors"
	"net"
	"net/netip"

	"github.com/gatework/snmp/internal/indexcodec"
	"github.com/gatework/snmp/internal/wireless"
)

// WirelessAddress keeps AP and client rows separate even when they have the
// same MAC index. On some controllers the index also includes the IP address.
type WirelessAddress = wireless.Address

const (
	ahIP        Symbol = "AH-INTERFACE-MIB::ahClientIP"
	ahRate      Symbol = "AH-INTERFACE-MIB::ahClientLastTxRate"
	nwssIP      Symbol = "NTWS-CLIENT-SESSION-MIB::ntwsClSessClientSessIpAddress"
	trapezeIP   Symbol = "TRAPEZE-NETWORKS-CLIENT-SESSION-MIB::trpzClSessClientSessIpAddress"
	bsnAPIP     Symbol = "AIRESPACE-WIRELESS-MIB::bsnApIpAddress"
	bsnEthernet Symbol = "AIRESPACE-WIRELESS-MIB::bsnAPEthernetMacAddress"
)

type addressColumns struct {
	client, clientMAC, ap, apMAC Symbol
}

func controllerColumns(id string) addressColumns {
	switch id {
	case "layer3.aruba":
		return addressColumns{client: nUserAPBSSID, ap: wlanAPIPAddress}
	case "airespace", "layer2.airespace", "layer3.c9800", "layer2.n2270":
		return addressColumns{client: bsnMobileStationIPAddress, ap: bsnAPIP, apMAC: bsnEthernet}
	case "layer2.nwss2300":
		return addressColumns{client: nwssIP}
	case "layer2.trapeze":
		return addressColumns{client: trapezeIP}
	case "layer2.aerohive":
		return addressColumns{client: ahIP, clientMAC: ahRate}
	}
	return addressColumns{}
}

// WirelessAddresses gathers observed IP and MAC associations without
// treating a controller or a switch port as an ARP peer.
func (c *Client) WirelessAddresses(ctx context.Context) (Sample[[]WirelessAddress], error) {
	ctx = c.Observation(ctx)
	return c.controllerAddresses(ctx, controllerColumns(c.Provider(ctx, "wireless")), "")
}

func (c *Client) controllerAddresses(ctx context.Context, cols addressColumns, projection string) (Sample[[]WirelessAddress], error) {
	out := Sample[[]WirelessAddress]{Completion: Unsupported, ObservedAt: c.session.SnapshotTime()}
	if cols.client == "" {
		return out, ErrUnsupported
	}
	out.Completion = Complete
	var issue error
	for _, ap := range []bool{false, true} {
		src, other := cols.client, cols.clientMAC
		if ap {
			src, other = cols.ap, cols.apMAC
		}
		if src == "" {
			continue
		}
		if projection == "at_paddr" && other != "" {
			src = other
		}
		rows, e := c.addressRows(ctx, src, ap)
		issue = errors.Join(issue, e)
		if projection == "" && other != "" {
			macs, me := c.addressRows(ctx, other, ap)
			issue = errors.Join(issue, me)
			mergeMACs(rows, macs, ap)
		}
		for _, k := range SortedIndices(rows) {
			out.Data = append(out.Data, rows[k])
		}
	}
	if issue != nil {
		out.Completion = Partial
		return out, errors.Join(ErrIncomplete, issue)
	}
	return out, nil
}

func (c *Client) addressRows(ctx context.Context, src Symbol, ap bool) (map[Index]WirelessAddress, error) {
	dir := c.Directory
	col, err := c.strategyColumn(ctx, src)
	rows := make(map[Index]WirelessAddress)
	for _, k := range SortedIndices(col.Data) {
		cell := col.Data[k]
		if cell.State != Present {
			continue
		}
		parts, e := dir.DecodeIndex(src, k)
		if e != nil {
			err = errors.Join(err, e)
			continue
		}
		row, e := wirelessAddress(src, k, parts, cell.Value)
		if e != nil {
			err = errors.Join(err, e)
			continue
		}
		row.AccessPoint = ap
		if row.Address.State == Present && row.Address.Value.IsUnspecified() && src != bsnAPIP && src != nUserAPBSSID {
			continue
		}
		rows[k] = row
	}
	return rows, err
}

func wirelessAddress(src Symbol, k Index, parts []indexcodec.Part, value Value) (WirelessAddress, error) {
	row := WirelessAddress{Key: k, Source: src}
	for _, p := range parts {
		switch p.Value.Kind {
		case Octets:
			mac, e := MAC(p.Value)
			if e != nil {
				return row, e
			}
			row.MAC = Field[net.HardwareAddr]{State: Present, Value: mac}
		case Address:
			addr, e := IP(p.Value)
			if e != nil {
				return row, e
			}
			row.Address = Field[netip.Addr]{State: Present, Value: addr}
		case UnknownKind, Integer, Unsigned, ObjectID, Missing:
		}
	}
	switch src {
	case nUserAPBSSID, ahRate:
	case bsnEthernet:
		mac, e := MAC(value)
		if e != nil {
			return row, e
		}
		row.MAC = Field[net.HardwareAddr]{State: Present, Value: mac}
	default:
		addr, e := IP(value)
		if e != nil {
			return row, e
		}
		row.Address = Field[netip.Addr]{State: Present, Value: addr}
	}
	if row.MAC.State != Present {
		return row, ErrMalformed
	}
	return row, nil
}

func mergeMACs(rows, macs map[Index]WirelessAddress, ap bool) {
	for k, v := range macs {
		row, ok := rows[k]
		if !ok {
			rows[k] = v
			continue
		}
		row.MAC = v.MAC
		rows[k] = row
	}
	if ap {
		for k, row := range rows {
			if _, ok := macs[k]; !ok {
				row.MAC = Field[net.HardwareAddr]{}
				rows[k] = row
			}
		}
	}
}
