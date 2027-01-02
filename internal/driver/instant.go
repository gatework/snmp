package driver

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strings"

	"github.com/gatework/snmp/internal/model"
	"github.com/gatework/snmp/internal/query"
	"github.com/gatework/snmp/internal/wireless"
)

// Instant APs expose their own MAC on BR0 with eth0 as an older fallback.
// A second Ethernet port or a virtual radio can have an unrelated address.
func (r *baseMACReader) instantMAC(ctx context.Context) net.HardwareAddr {
	names, err := query.ReadColumn(ctx, r.client.reader, r.client.Directory, query.Column[string]{Symbol: ifDescr, Decode: query.RawText})
	if err != nil {
		r.issue = err
		return nil
	}
	macs, err := r.client.strategyColumn(ctx, ifPhysAddress)
	if err != nil {
		r.issue = err
		return nil
	}
	for _, want := range []string{"BR0", "eth0"} {
		var selected net.HardwareAddr
		for k, name := range names.Data {
			if name.State != Present || name.Value != want || macs.Data[k].State != Present {
				continue
			}
			addr := r.binary(macs.Data[k].Value)
			if r.issue != nil {
				return nil
			}
			if addr == nil || [6]byte(addr) == [6]byte{} {
				continue
			}
			if selected != nil && [6]byte(selected) != [6]byte(addr) {
				r.issue = fmt.Errorf("%s: conflicting interface addresses: %w", want, ErrMalformed)
				return nil
			}
			selected = addr
		}
		if selected != nil {
			return selected
		}
	}
	return nil
}

// A conductor is a movable role. Its serial belongs to the selected AP.
// Only a complete inventory of one AP can fill Serial.
func (c *Client) instantInventory(ctx context.Context, data *Inventory) error {
	aps, err := wireless.ReadAccessPoints(ctx, c.ReadOperation(ctx), "layer3.arubainstant")
	if err != nil {
		if model.Only(err, ErrUnsupported) {
			return nil
		}
		return err
	}
	if len(aps.Data) == 0 {
		return nil
	}
	if len(aps.Data) == 1 {
		data.SerialCandidate = instantSerial(aps.Data[0])
		if data.Serial.State != Present && data.SerialCandidate.State == Present {
			data.Serial = data.SerialCandidate
		}
		return nil
	}
	for _, source := range []Symbol{"AI-AP-MIB::aiConductorIPAddress", "AI-AP-MIB::aiMasterIPAddress"} {
		var ip Field[netip.Addr]
		if err := scalar(ctx, c.reader, source, IP, &ip); err != nil && !model.Only(err, ErrUnsupported) {
			return err
		}
		if ip.State != Present || ip.Value.IsUnspecified() {
			continue
		}
		if !ip.Value.Is4() {
			return fmt.Errorf("%s: %w", source, ErrMalformed)
		}
		var chosen *wireless.AccessPoint
		for i := range aps.Data {
			ap := &aps.Data[i]
			if ap.Address.State != Present || ap.Address.Value != ip.Value {
				continue
			}
			if chosen != nil {
				return fmt.Errorf("%s: ambiguous AP address: %w", source, ErrMalformed)
			}
			chosen = ap
		}
		if chosen != nil {
			data.SerialCandidate = instantSerial(*chosen)
		}
		return nil
	}
	return nil
}

func instantSerial(ap wireless.AccessPoint) Field[string] {
	f := ap.Serial
	if f.State == Present {
		f.Value = strings.TrimSpace(f.Value)
		if f.Value == "" {
			f.State = Absent
		}
	}
	return f
}
