package wireless

import (
	"context"
	"math"
	"net"
	"time"

	"github.com/gatework/snmp/internal/model"
	"github.com/gatework/snmp/internal/query"
	"github.com/gatework/snmp/internal/schema"
)

// ClientStatistics retains each station's original index and counter direction.
// Perspective is "station", "access-point" or empty if the MIB does not define
// a direction. RSSI follows the source units. Rates are in bits per second.
type ClientStatistics struct {
	Key                  model.Index
	Source               model.Symbol
	Station              net.HardwareAddr
	BSSID                model.Field[net.HardwareAddr]
	Interface            model.Field[model.IfIndex]
	SSID                 model.Field[[]byte]
	Perspective          string
	UnicastOnly          bool
	RXBytes, TXBytes     model.Field[uint64]
	RXPackets, TXPackets model.Field[uint64]
	RSSI, SNR, Quality   model.Field[int32]
	Uptime               model.Field[time.Duration]
	RatesBPS             model.Field[[]uint64]
}

// ReadClientStatistics reads counters and signal measurements using a single
// observation. Distinct BSSIDs, interfaces and SSIDs retain separate rows.
func ReadClientStatistics(ctx context.Context, op Source, driver string) (model.Sample[[]ClientStatistics], error) {
	cols := Clients(driver)
	decode, err := StationDecoder(schema.ForReader(op), cols.RXBytes)
	if err != nil {
		return model.Sample[[]ClientStatistics]{Completion: model.Unsupported}, err
	}
	table := newTable(op)
	rx := readCells(ctx, table, cols.RXBytes, query.Uint64)
	tx := readCells(ctx, table, cols.TXBytes, query.Uint64)
	rxPackets := readCells(ctx, table, cols.RXPackets, query.Uint64)
	txPackets := readCells(ctx, table, cols.TXPackets, query.Uint64)
	rssi := readCells(ctx, table, cols.RSSI, Signed)
	snr := readCells(ctx, table, cols.SNR, Signed)
	quality := readCells(ctx, table, cols.Quality, Signed)
	rates := readCells(ctx, table, cols.Rate, cols.RateDecoder)
	uptime := readCells(ctx, table, cols.Uptime, func(v model.Value) (time.Duration, error) {
		n, err := query.Uint64(v)
		if err != nil || n > math.MaxUint32 {
			return 0, model.ErrMalformed
		}
		return time.Duration(n) * cols.UptimeUnit, nil
	})
	rows := make([]ClientStatistics, 0, len(table.keys))
	for _, k := range table.indices() {
		station, err := decode(k)
		if err != nil {
			table.add(err)
			continue
		}
		rows = append(rows, ClientStatistics{
			Key: k, Source: cols.RXBytes, Station: station.MAC, BSSID: station.BSSID, Interface: station.Interface, SSID: station.SSID,
			Perspective: cols.Perspective, UnicastOnly: cols.Unicast, RXBytes: rx.at(k), TXBytes: tx.at(k),
			RXPackets: rxPackets.at(k), TXPackets: txPackets.at(k), RSSI: rssi.at(k), SNR: snr.at(k),
			Quality: quality.at(k), Uptime: uptime.at(k), RatesBPS: rates.at(k),
		})
	}
	status, err := table.status()
	return model.Sample[[]ClientStatistics]{Data: rows, Completion: status, ObservedAt: op.SnapshotTime()}, err
}
