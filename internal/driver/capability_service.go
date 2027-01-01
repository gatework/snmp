package driver

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/gatework/snmp/internal/model"
	"github.com/gatework/snmp/internal/query"
	"github.com/gatework/snmp/internal/schema"
	"github.com/gatework/snmp/internal/switching"
)

// ServiceBinding describes a VNI or I-SID. A zero interface identifies a VLAN-wide binding.
type ServiceBinding = switching.ServiceBinding

var firstVNI = regexp.MustCompile(`[0-9]+`)

// ServiceBindings reads the selected service tables. Probe the first Nexus VNI
// with an exact GET before walking the columns. The session routes both
// overlay columns exclusively through WalkNext to avoid GETBULK overshoot.
func (c *Client) ServiceBindings(ctx context.Context) (Sample[[]ServiceBinding], error) {
	ctx = c.operation(ctx)
	service := c.strategy(ctx).services
	if service.read == nil {
		return Sample[[]ServiceBinding]{Completion: Unsupported, ObservedAt: c.SnapshotTime()}, ErrUnsupported
	}
	return service.read(c, ctx)
}

func (c *Client) nexusBindings(ctx context.Context) (Sample[[]ServiceBinding], error) {
	out := Sample[[]ServiceBinding]{Completion: Unsupported, ObservedAt: time.Now().UTC()}
	if s, ok := c.reader.(interface{ SnapshotTime() time.Time }); ok {
		out.ObservedAt = s.SnapshotTime()
	}
	active, err := nexusOverlay(ctx, c.reader)
	if err != nil {
		out.Completion = Unverified
		return out, errors.Join(ErrIncomplete, err)
	}
	if !active {
		out.Completion = Complete
		return out, nil
	}
	t := project(ctx, c.reader, cnvoVNetVLAN)
	t.load(ctx, cnvoVNetVNIType)
	var rows []ServiceBinding
	for _, k := range t.keys() {
		p, err := indexParts(k, 2)
		typ := t.number(cnvoVNetVNIType, k)
		vlan := t.number(cnvoVNetVLAN, k)
		if err != nil || p[0] == 0 || p[1] == 0 || p[1] > 16777215 || typ.State != Present || vlan.State != Present {
			t.invalid(t.primary, k)
			continue
		}
		if typ.Value != 2 || vlan.Value == 0 {
			continue
		}
		if vlan.Value > 4094 {
			t.invalid(t.primary, k)
			continue
		}
		rows = append(rows, ServiceBinding{Key: k, Source: t.primary, Instance: p[0], VNI: p[1], VLAN: vlan.Value})
	}
	return t.finish(rows)
}

func nexusOverlay(ctx context.Context, r Reader) (bool, error) {
	// NX-OS publishes the configured VNIs as a column. Probe interface 1.
	dir := schema.ForReader(r)
	cfg, err := query.ReadLeaf(ctx, r, dir, cnvoNvoConfiguredVNI, query.Selection{Exact: "1"})
	// An offline recording may contain only the two completed column walks.
	if model.Only(err, ErrOfflineMiss) {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	if cfg.Data["1"].State == Absent {
		return false, ErrMissing
	}
	text, err := Text(cfg.Data["1"].Value)
	if err != nil {
		return false, err
	}
	if strings.TrimSpace(text) == "--" {
		return false, nil
	}
	first := firstVNI.FindString(text)
	n, err := strconv.ParseUint(first, 10, 24)
	if err != nil || n == 0 {
		return false, fmt.Errorf("%s: %w", cnvoNvoConfiguredVNI, ErrMalformed)
	}
	key := Index("1." + strconv.FormatUint(n, 10))
	probe, err := query.ReadLeaf(ctx, r, dir, cnvoVNetVLAN, query.Selection{Exact: key})
	if err != nil && !model.Only(err, ErrOfflineMiss) {
		return false, fmt.Errorf("first VNI: %w", err)
	}
	if probe.Data[key].State == Absent {
		return false, fmt.Errorf("first VNI: %w", ErrMissing)
	}
	return true, nil
}
