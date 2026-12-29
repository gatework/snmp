package driver

import (
	"context"
	"errors"
	"fmt"

	"github.com/gatework/snmp/internal/accessline"
)

// ADSLStats records one transceiver's channel counters. Current and
// previous transmit rates are in bits per second. Fast channels need not
// report interleave delay.
type ADSLStats = accessline.ADSLStats

// ADSLChannel associates central (ATUC) and remote (ATUR) values by ifIndex.
type ADSLChannel = accessline.ADSLChannel

type transceiverColumns struct {
	delay, current, previous, crc Symbol
}

var atuc = transceiverColumns{
	"ADSL-LINE-MIB::adslAtucChanInterleaveDelay", "ADSL-LINE-MIB::adslAtucChanCurrTxRate",
	"ADSL-LINE-MIB::adslAtucChanPrevTxRate", "ADSL-LINE-MIB::adslAtucChanCrcBlockLength",
}

var atur = transceiverColumns{
	"ADSL-LINE-MIB::adslAturChanInterleaveDelay", "ADSL-LINE-MIB::adslAturChanCurrTxRate",
	"ADSL-LINE-MIB::adslAturChanPrevTxRate", "ADSL-LINE-MIB::adslAturChanCrcBlockLength",
}

// ADSLChannels reads the eight ADSL-LINE-MIB fields inherited by the
// discovered profile. Sparse coverage on one side does not hide the other.
func (c *Client) ADSLChannels(ctx context.Context) (Sample[[]ADSLChannel], error) {
	ctx = c.operation(ctx)
	t, keys := c.accessColumns(ctx, c.strategy(ctx).ADSL,
		atuc.delay, atuc.current, atuc.previous, atuc.crc, atur.delay, atur.current, atur.previous, atur.crc)
	rows := make([]ADSLChannel, 0, len(keys))
	for _, key := range keys {
		index, err := ParseIfIndex(key)
		if err != nil {
			t.invalid(t.primary, key)
			continue
		}
		rows = append(rows, ADSLChannel{
			Index: index, ATUC: adslStats(t, key, atuc), ATUR: adslStats(t, key, atur),
		})
	}
	return finishProjection(t, rows)
}

func adslStats(t *projection, key Index, cols transceiverColumns) ADSLStats {
	return ADSLStats{
		InterleaveDelayMS: t.number(cols.delay, key),
		CurrentTxBPS:      t.number(cols.current, key),
		PreviousTxBPS:     t.number(cols.previous, key),
		CRCBlockBytes:     t.number(cols.crc, key),
	}
}

// Every status column can independently establish a row. Keep the summary
// coverage separate from individual columns so sparse and missing differ.
func (c *Client) accessColumns(ctx context.Context, enabled bool, keys ...Symbol) (*projection, []Index) {
	const coverage Symbol = "access"
	t := &projection{reader: c.reader, columns: make(map[Symbol]Sample[map[Index]Field[Value]]), primary: coverage}
	status := Unsupported
	if !enabled {
		t.columns[coverage] = Sample[map[Index]Field[Value]]{Completion: Unsupported}
		return t, nil
	}
	dir := c.Directory
	indices := make(map[Index]struct{})
	for _, key := range keys {
		if err := ctx.Err(); err != nil {
			t.issues = append(t.issues, err)
			break
		}
		col, err := c.strategyColumn(ctx, key)
		if len(t.columns) == 0 {
			t.observed = col.ObservedAt
		}
		t.columns[key] = col
		if col.Completion == Unsupported && errors.Is(err, ErrUnsupported) {
			continue
		}
		status = Complete
		if err != nil {
			t.issues = append(t.issues, fmt.Errorf("%s: %w", key, err))
		}
		for i := range col.Data {
			if _, err := dir.DecodeIndex(key, i); err != nil {
				t.invalid(key, i)
				continue
			}
			indices[i] = struct{}{}
		}
	}
	t.columns[coverage] = Sample[map[Index]Field[Value]]{Completion: status}
	return t, SortedIndices(indices)
}
