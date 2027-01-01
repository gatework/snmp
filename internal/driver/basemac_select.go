package driver

import (
	"bytes"
	"context"
	"encoding/hex"
	"net"
	"regexp"
	"slices"
	"strings"

	"github.com/gatework/snmp/internal/model"
)

func (r *baseMACReader) topology(ctx context.Context, owner string) net.HardwareAddr {
	if owner == "layer1.s3000" {
		ports := r.column(ctx, "s3000_topo_port")
		for _, k := range SortedIndices(ports) {
			if ports[k].State != Present {
				continue
			}
			n, err := Uint64(ports[k].Value)
			if err != nil {
				r.issue = err
				break
			}
			if n == 0 {
				return r.binary(r.column(ctx, "s3000_topo_mac")[k].Value)
			}
		}
		return nil
	}
	rows := r.column(ctx, "sonmp_topo_mac")
	if model.Only(r.issue, ErrUnsupported) || r.issue == nil && len(rows) == 0 {
		r.issue = nil
		rows = r.column(ctx, "sonmp_topo_e_mac")
	}
	for _, k := range SortedIndices(rows) {
		// Both validated INDEX layouts begin with slot and port.
		if parts := strings.SplitN(string(k), ".", 3); len(parts) == 3 && parts[1] == "0" {
			return r.binary(rows[k].Value)
		}
	}
	return nil
}

// Use numeric OID order unless a driver requires an address-based tie break.
func (r *baseMACReader) interfaceMAC(ctx context.Context, owner string) net.HardwareAddr {
	key := "i_mac"
	if owner == "layer2.allied" {
		key = "ip_mac"
	}
	rows := r.column(ctx, key)
	keys := SortedIndices(rows)
	switch owner {
	case "layer2.hirschmann":
		desc := r.column(ctx, "i_description")
		indices := SortedIndices(desc)
		slices.Sort(indices)
		for _, k := range indices {
			if name := string(desc[k].Value.Bytes); len(name) > 3 && strings.HasPrefix(name, "CPU") {
				return r.binary(rows[k].Value)
			}
		}
		return nil
	case "layer2.ubiquiti":
		return r.ubiquiti(ctx, rows)
	case "layer3.contivity":
		slices.Sort(keys)
	}
	for _, k := range keys {
		if rows[k].State == Present && len(rows[k].Value.Bytes) == 6 {
			return r.binary(rows[k].Value)
		}
	}
	return nil
}

var baseEthernet = regexp.MustCompile("(?i)^eth[0-9]+$")

func (r *baseMACReader) ubiquiti(ctx context.Context, macs map[Index]Field[Value]) net.HardwareAddr {
	descriptions := r.column(ctx, "i_description")
	keys := SortedIndices(descriptions)
	count := 0
	for _, k := range keys {
		name := string(descriptions[k].Value.Bytes)
		if strings.Contains(name, "CPU") && len(macs[k].Value.Bytes) == 6 {
			return r.binary(macs[k].Value)
		}
		if baseEthernet.MatchString(name) {
			count++
		}
	}
	if count == 0 {
		return nil
	}
	// EdgeOS counts physical ethN interfaces. Twelve selects eth11 only
	// if no explicit wireless product name supersedes that inference.
	models := r.column(ctx, "dot11_prod_name")
	product := ""
	for _, k := range SortedIndices(models) {
		if models[k].State == Present {
			product = string(models[k].Value.Bytes)
			break
		}
	}
	er12 := strings.Contains(product, "EdgeRouter 12")
	if product == "" && count == 12 {
		desc := strings.ToLower(string(r.scalar(ctx, "description").Bytes))
		er12 = strings.Contains(desc, "edgeos") && !strings.HasPrefix(desc, "edgeswitch")
	}
	primary := "eth0"
	if er12 {
		primary = "eth11"
	}
	for _, k := range keys {
		if string(descriptions[k].Value.Bytes) == primary && len(macs[k].Value.Bytes) == 6 {
			return r.binary(macs[k].Value)
		}
	}
	return nil
}

func (r *baseMACReader) bridge(ctx context.Context, owner string) net.HardwareAddr {
	m := r.binary(r.scalar(ctx, "b_mac"))
	if owner == "layer2.tplink" {
		if m != nil {
			return m
		}
		v := r.scalar(ctx, "tp_sysinfo_mac")
		return r.parseMAC(string(v.Bytes))
	}
	if m == nil || bytes.Equal(m, []byte{0, 0, 0, 0, 0, 0}) {
		return r.binary(r.scalar(ctx, "mac"))
	}
	return m
}

func (r *baseMACReader) exinda(ctx context.Context) net.HardwareAddr {
	v := r.scalar(ctx, "serial1")
	if len(v.Bytes) != 12 {
		return nil
	}
	m := make(net.HardwareAddr, 6)
	if _, err := hex.Decode(m, v.Bytes); err != nil {
		r.issue = ErrMalformed
		return nil
	}
	return m
}

func (r *baseMACReader) aerohive(ctx context.Context) net.HardwareAddr {
	v := r.scalar(ctx, "ah_mac")
	if len(v.Bytes) > 0 {
		// HiveOS stores three four-digit groups separated by colons.
		text := string(v.Bytes)
		if len(text) == 14 && text[4] == ':' && text[9] == ':' {
			text = strings.ReplaceAll(text, ":", ".")
		}
		return r.parseMAC(text)
	}
	var best net.HardwareAddr
	for _, f := range r.column(ctx, "i_mac") {
		if f.State != Present {
			continue
		}
		mac := r.binary(f.Value)
		if mac != nil && (best == nil || bytes.Compare(mac, best) < 0) {
			best = mac
		}
	}
	return best
}

func (r *baseMACReader) chassis(ctx context.Context, owner string) net.HardwareAddr {
	if owner == "layer3.fortinet" {
		id := strings.TrimPrefix(string(r.scalar(ctx, "id").OID), ".")
		const sw = "1.3.6.1.4.1.12356.106"
		if id != sw && !strings.HasPrefix(id, sw+".") {
			return r.binary(r.scalar(ctx, "mac"))
		}
	}
	v := r.scalar(ctx, "lldp_loc_id_type")
	if v.Kind != UnknownKind {
		kind, err := Uint64(v)
		if err != nil {
			r.issue = err
			return nil
		}
		if kind == 4 || kind != 0 && owner == "layer3.mikrotik" {
			id := r.scalar(ctx, "lldp_loc_id_os")
			if kind == 4 {
				if len(id.Bytes) == 6 {
					return r.binary(id)
				}
				if m, err := net.ParseMAC(string(id.Bytes)); err == nil && len(m) == 6 {
					return m
				}
			} else if len(id.Bytes) > 0 && string(id.Bytes) != "0" {
				// A local chassis identifier is not necessarily a MAC.
				return r.parseMAC(string(id.Bytes))
			}
		}
	}
	return r.binary(r.scalar(ctx, "mac"))
}
