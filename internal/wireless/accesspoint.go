package wireless

import (
	"context"
	"net"
	"net/netip"

	"github.com/gatework/snmp/internal/model"
	"github.com/gatework/snmp/internal/query"
	"github.com/gatework/snmp/internal/schema"
)

// AccessPoint identifies an AP by the MAC address in the source table's index.
// The radio and Ethernet MACs can be different. Uplinks have separate coverage.
type AccessPoint struct {
	Key                       model.Index
	Source                    model.Symbol
	MAC                       net.HardwareAddr
	Name, Model, Serial       model.Field[string]
	Address                   model.Field[netip.Addr]
	EthernetMAC               model.Field[net.HardwareAddr]
	SiteTag, PolicyTag, RFTag model.Field[string]
	TagSource                 model.Field[string]
	Uplinks                   model.Sample[[]APUplink]
}

// APUplink reports a controller's CDP neighbor for one access point.
type APUplink struct {
	DeviceIndex uint32
	Name, Port  model.Field[string]
	Address     model.Field[netip.Addr]
}

// ReadAccessPoints joins inventory and controller tags on the advertised AP index.
// Multiple CDP neighbors are retained in numeric device index order.
func ReadAccessPoints(ctx context.Context, op Source, driver string) (model.Sample[[]AccessPoint], error) {
	cols := APs(driver)
	if cols.Name == "" {
		return model.Sample[[]AccessPoint]{Completion: model.Unsupported}, model.ErrUnsupported
	}
	table := newTable(op)
	names := readCells(ctx, table, cols.Name, query.Text)
	models := readCells(ctx, table, cols.Model, query.Text)
	serials := readCells(ctx, table, cols.Serial, query.Text)
	addresses := readCells(ctx, table, cols.Address, query.IP)
	ethernet := readCells(ctx, table, cols.Ethernet, query.MAC)
	sites := readCells(ctx, table, cols.Site, query.Text)
	policies := readCells(ctx, table, cols.Policy, query.Text)
	rf := readCells(ctx, table, cols.RF, query.Text)
	sources := readCells(ctx, table, cols.TagSource, tagDecoder(schema.ForReader(op), cols.TagSource))
	var links map[[6]byte][]APUplink
	var coverage model.Completion
	if cols.CDP && len(table.keys) > 0 {
		var err error
		links, coverage, err = apUplinks(ctx, op)
		if coverage != model.Unsupported {
			table.add(err)
		}
	}
	rows := make([]AccessPoint, 0, len(table.keys))
	for _, k := range table.indices() {
		mac, _, err := APKey(k, false)
		if err != nil {
			table.add(err)
			continue
		}
		rows = append(rows, AccessPoint{
			Key: k, Source: cols.Name, MAC: mac[:], Name: names.at(k), Model: models.at(k), Serial: serials.at(k),
			Address: addresses.at(k), EthernetMAC: ethernet.at(k), SiteTag: sites.at(k), PolicyTag: policies.at(k),
			RFTag: rf.at(k), TagSource: sources.at(k),
			Uplinks: model.Sample[[]APUplink]{Data: links[mac], Completion: coverage, ObservedAt: op.SnapshotTime()},
		})
	}
	status, err := table.status()
	return model.Sample[[]AccessPoint]{Data: rows, Completion: status, ObservedAt: op.SnapshotTime()}, err
}

func tagDecoder(dir schema.Catalog, sym model.Symbol) query.Decoder[string] {
	obj, _ := dir.Lookup(sym)
	return func(v model.Value) (string, error) {
		code, err := Signed(v)
		if err != nil {
			return "", err
		}
		for name, n := range obj.Enums {
			if n == int64(code) {
				return name, nil
			}
		}
		return "", model.ErrMalformed
	}
}

func apUplinks(ctx context.Context, r model.Reader) (map[[6]byte][]APUplink, model.Completion, error) {
	table := newTable(r)
	names := readCells(ctx, table, UplinkName, query.Text)
	ports := readCells(ctx, table, UplinkPort, query.Text)
	addresses := readCells(ctx, table, UplinkAddress, query.IP)
	links := make(map[[6]byte][]APUplink)
	for _, k := range table.indices() {
		mac, id, err := APKey(k, true)
		if err != nil {
			table.add(err)
			continue
		}
		links[mac] = append(links[mac], APUplink{DeviceIndex: id, Name: names.at(k), Port: ports.at(k), Address: addresses.at(k)})
	}
	status, err := table.status()
	return links, status, err
}
