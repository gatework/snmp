package main

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"

	"github.com/gatework/snmp"
)

//go:embed testdata/alias.json
var examplePlan []byte

type arguments struct {
	Name    string     `json:"name"`
	Symbol  string     `json:"symbol"`
	Index   snmp.Index `json:"index"`
	Prefix  snmp.Index `json:"prefix"`
	tool    bool
	Device  string          `json:"device"`
	MAC     string          `json:"mac"`
	IP      string          `json:"ip"`
	Port    string          `json:"port"`
	IfIndex snmp.IfIndex    `json:"if_index"`
	Limit   int             `json:"limit"`
	Cursor  string          `json:"cursor"`
	Plan    json.RawMessage `json:"plan"`
	Alias   string          `json:"alias"`
}

// One serial transport session owns this authorized offline asset. A real
// host resolves the asset and permissions before constructing a service.
type service struct {
	client   *snmp.Client
	current  *snmp.CollectionSnapshot
	revision int
	preview  func(context.Context, snmp.IfIndex, string) (snmp.Plan, error)
}

func newDemo(ctx context.Context) (*service, error) {
	c, err := snmp.New(demoReader{})
	if err != nil {
		return nil, err
	}
	if err = ctx.Err(); err != nil {
		_ = c.Close()
		return nil, err
	}
	return &service{client: c, preview: demoPreview}, nil
}

func (s *service) close() error { return s.client.Close() }

// This example replays one reviewed input shape. A managed read-only host can
// inject a function using device.Changes().Plan(ctx, snmp.SetPortAlias(id, alias)).
func demoPreview(ctx context.Context, id snmp.IfIndex, alias string) (snmp.Plan, error) {
	if err := ctx.Err(); err != nil {
		return snmp.Plan{}, err
	}
	if id != 1 || alias != "desk-1" {
		return snmp.Plan{}, errors.New("offline preview requires interface 1 and alias desk-1")
	}
	return snmp.ParsePlanContext(ctx, examplePlan)
}

func (s *service) call(ctx context.Context, op string, a arguments) (snmp.ResultPage, error) {
	report, req, err := s.prepare(ctx, op, a, 1)
	if err != nil {
		return snmp.ResultPage{}, err
	}
	return report.Page(req)
}

func (s *service) callV2(ctx context.Context, op string, a arguments) (snmp.ResultPageV2, error) {
	report, req, err := s.prepare(ctx, op, a, 2)
	if err != nil {
		return snmp.ResultPageV2{}, err
	}
	return report.PageV2(req)
}

func (s *service) prepare(ctx context.Context, op string, a arguments, version int) (snmp.Report, snmp.PageRequest, error) {
	req := snmp.PageRequest{Device: defaultDevice, Limit: a.Limit, Cursor: a.Cursor}
	if err := ctx.Err(); err != nil {
		return snmp.Report{}, req, err
	}
	if a.Device != "" && a.Device != defaultDevice {
		return snmp.Report{}, req, errors.New("device not authorized")
	}
	switch op {
	case "port.counters", "port.rates":
		return frozenCounters(op, a, req)
	case "mib.inspect", "method.list", "method.describe", "method.check", "method.read":
		// Only this offline recording can be reread at a fixed revision.
		req.Snapshot = fmt.Sprintf("fixture-v1-%d-%s", s.revision, s.client.Device().Catalog().Version())
		report, err := s.methodReport(ctx, op, a, version)
		return report, req, err
	case "plan.review", "change.preview":
		return s.review(ctx, op, a, req)
	}
	if _, ok := lookupOperation(op); !ok {
		return snmp.Report{}, req, errors.New("operation unavailable")
	}
	if s.current == nil || op == "device.collect" && a.Cursor == "" {
		// The demo materializes a fixed recording. Only device.collect refreshes
		// an existing snapshot. Ordinary queries must never initiate live I/O.
		q := snmp.CollectionQuery{Inventory: &snmp.InventoryQuery{Entities: true}, Endpoints: &snmp.EndpointQuery{}}
		current, err := s.client.Device().Collect(ctx, q)
		if err != nil && current == nil {
			return snmp.Report{}, req, errors.New("collection failed")
		}
		if err := ctx.Err(); err != nil {
			return snmp.Report{}, req, err
		}
		s.current = current
		s.revision++
	}
	report, err := s.report(op, a)
	req.Snapshot = fmt.Sprintf("fixture-v1-%d", s.revision)
	return report, req, err
}

func (s *service) review(ctx context.Context, op string, a arguments, req snmp.PageRequest) (snmp.Report, snmp.PageRequest, error) {
	var plan snmp.Plan
	var err error
	preview := op == "change.preview"
	if preview {
		plan, err = s.preview(ctx, a.IfIndex, a.Alias)
		if err != nil || plan.DeviceID() != defaultDevice {
			return snmp.Report{}, req, errors.New("offline preview requires --if-index 1 --alias desk-1")
		}
	} else {
		plan, err = snmp.ParsePlanContext(ctx, a.Plan)
		if err != nil || plan.DeviceID() != defaultDevice {
			return snmp.Report{}, req, errors.New("invalid or unauthorized plan")
		}
	}
	page, err := snmp.ReviewPlan(plan, preview)
	if err != nil {
		return snmp.Report{}, req, err
	}
	req.Snapshot, req.Limit = page.Snapshot, 100
	return snmp.MethodReport(page.Operation, "", page.ObservedAt, snmp.Complete, page.Rows), req, nil
}

func (s *service) report(op string, a arguments) (snmp.Report, error) {
	snap := s.current
	switch op {
	case "device.inventory":
		return snap.InventoryReport(), nil
	case "device.collect":
		return snap.CollectionReport(), nil
	case "binding.list":
		return snap.BindingReport(), nil
	case "mac.list":
		return snap.MACReport(), nil
	case "node.locate":
		if a.IP != "" {
			ip, err := netip.ParseAddr(a.IP)
			if err == nil && ip.Zone() == "" {
				return snap.LocateIPReport(ip), nil
			}
		} else if m, err := net.ParseMAC(a.MAC); err == nil && len(m) == 6 {
			return snap.LocateMACReport([6]byte(m)), nil
		}
	case "port.observe", "port.issues":
		id := a.IfIndex
		if a.Port != "" {
			matches := snap.Ports().LookupKey(a.Port)
			if matches.Completion != snmp.Complete || len(matches.Data) != 1 {
				return snmp.Report{}, errors.New("missing or ambiguous port key")
			}
			id = matches.Data[0].Interface
		}
		if _, ok := snap.Ports().Lookup(id); !ok && (id != 0 || op == "port.observe") {
			return snmp.Report{}, errors.New("interface not observed")
		}
		return snap.PortReport(id, op == "port.issues"), nil
	}
	return snmp.Report{}, errors.New("invalid query")
}
