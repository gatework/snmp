package driver

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/gatework/snmp/internal/query"
)

// Each VRF operation is scoped to one session and profile. Internal joins
// reuse a column only within this operation, including its coverage state.
type vrfRead struct {
	*projection
	client                                  *Client
	id                                      string
	modeSet                                 bool
	contextual, routePorts, connected, voss bool
	excluded                                map[string][]IfIndex
	contexts                                map[string]string
	reserved                                map[string]bool
}

func (c *Client) vrfRead(ctx context.Context) *vrfRead {
	t := &projection{reader: c.reader, columns: make(map[Symbol]Sample[map[Index]Field[Value]]), observed: time.Now().UTC()}
	if clock, ok := c.reader.(interface{ SnapshotTime() time.Time }); ok {
		t.observed = clock.SnapshotTime()
	}
	id := c.Provider(ctx, "routing")
	if id == "layer3.fortinet" {
		t.legacyIPv4 = fortinetIPv4{c.Directory}
	}
	return &vrfRead{projection: t, client: c, id: id}
}

func (v *vrfRead) cisco() bool {
	return ciscoRouting(v.id)
}

func ciscoRouting(id string) bool {
	switch id {
	case "layer3.cisco", "layer3.ciscoswitch", "layer3.c3550", "layer3.c4000", "layer3.c6500", "layer3.nexus":
		return true
	}
	return false
}

func (v *vrfRead) mode(ctx context.Context) {
	if v.modeSet {
		return
	}
	v.modeSet = true
	v.connected = v.cisco() || v.id == "layer3.h3c"
	switch v.id {
	case "layer3.nexus", "layer3.juniper", "layer3.arista":
		v.contextual = true
	case "layer3.voss", "rapidcityvrf":
		v.voss, v.contextual, v.routePorts, v.connected = true, true, true, true
	case "layer3.extreme":
		desc, err := query.Get(ctx, v.client.reader, v.client.Directory, query.Scalar[string]{Symbol: "SNMPv2-MIB::sysDescr", Decode: Text})
		if err == nil && desc.State != Present {
			err = ErrMissing
		}
		if err != nil {
			v.issues = append(v.issues, err)
			return
		}
		if strings.Contains(strings.ToLower(desc.Value), "xos") {
			v.contextual, v.routePorts, v.connected = true, true, true
		}
	}
}

func (v *vrfRead) whole() bool { return len(v.issues) == 0 && v.rowIssue == nil }

func (v *vrfRead) loadVRF(ctx context.Context, syms ...Symbol) {
	for _, sym := range syms {
		if _, ok := v.columns[sym]; ok {
			continue
		}
		if err := ctx.Err(); err != nil {
			v.issues = append(v.issues, err)
			return
		}
		col, err := v.fetch(ctx, sym)
		if v.primary == "" || v.columns[v.primary].Completion == Unsupported ||
			len(v.columns[v.primary].Data) == 0 && len(col.Data) > 0 {
			v.primary = sym
		}
		if err != nil && col.Completion != Unsupported {
			v.issues = append(v.issues, fmt.Errorf("%s: %w", sym, err))
		}
	}
}

func vrfResult[T any](v *vrfRead, data T, err error) (Sample[T], error) {
	out := Sample[T]{Completion: Complete, ObservedAt: v.observed, Data: data}
	if !v.whole() || errors.Is(err, ErrIncomplete) {
		out.Completion = Partial
		return out, errors.Join(ErrIncomplete, err, v.rowIssue, errors.Join(v.issues...))
	}
	if err != nil {
		out.Completion = Unsupported
	}
	return out, err
}

func vrfNameOK(name string) bool {
	return name != "" && len(name) <= 255 && !strings.ContainsRune(name, 0)
}

func (v *vrfRead) list(ctx context.Context, names []string) ([]Instance, error) {
	for _, name := range names {
		if !vrfNameOK(name) {
			return nil, ErrMalformed
		}
	}
	if v.client.scope != "" {
		return nil, fmt.Errorf("VRF list requires default context: %w", ErrUnsupported)
	}
	v.mode(ctx)
	s, err := v.instances(ctx)
	if err != nil && !errors.Is(err, ErrUnsupported) && len(s.Data) == 0 {
		return nil, err
	}
	out := make(map[string]Instance)
	for _, row := range s.Data {
		if row.Default {
			row.Name = "default"
		}
		if row.Kind == "" {
			row.Kind = "vrf"
		}
		if row.Default {
			row.Kind = "default"
		}
		row.ListedBy = "device"
		if prior, ok := out[row.Name]; ok && prior.Source != row.Source {
			v.invalid(row.Source, "0")
		}
		out[row.Name] = row
	}
	if len(out) == 0 && v.whole() {
		for _, name := range names {
			out[name] = Instance{Name: name, Kind: "vrf", ListedBy: "caller"}
		}
		out["default"] = Instance{Name: "default", Kind: "default", Default: true, ListedBy: "device"}
	}
	if v.id == "layer3.nexus" {
		v.loadVRF(ctx, cContextMappingVRFName)
	}
	rows := make([]Instance, 0, len(out))
	for _, name := range slices.Sorted(maps.Keys(out)) {
		row := out[name]
		if v.contextual && !row.Default {
			if scope, ok := v.scopeOf(ctx, name); ok {
				row.ContextNames = []string{scope}
			} else {
				row.ContextNames = nil
			}
		}
		rows = append(rows, row)
	}
	return rows, nil
}

// VRFSnapshot evaluates the list and its completeness with one set of inputs.
func (c *Client) VRFSnapshot(ctx context.Context, names []string) (Sample[[]Instance], Field[bool], error) {
	ctx = c.operation(ctx)
	v := c.vrfRead(ctx)
	rows, err := v.list(ctx, names)
	var authority Field[bool]
	if err == nil && v.whole() {
		authority, err = c.authority(ctx, v, rows)
	}
	result, err := vrfResult(v, rows, err)
	return result, authority, err
}

func (c *Client) authority(ctx context.Context, v *vrfRead, rows []Instance) (Field[bool], error) {
	var count uint32
	covered := true
	listed := false
	for _, row := range rows {
		if row.ListedBy == "caller" {
			return Field[bool]{State: Present}, nil
		}
		listed = listed || row.Source != ""
		if !row.Default {
			count++
		}
		if !row.Default || len(rows) == 1 {
			covered = covered && v.membershipCovered(row)
		}
	}
	configured, err := query.Get(ctx, c.reader, c.Directory, query.Scalar[uint32]{
		Symbol: "MPLS-L3VPN-STD-MIB::mplsL3VpnConfiguredVrfs", Decode: unsigned32,
	})
	if err != nil && !errors.Is(err, ErrUnsupported) {
		return Field[bool]{}, errors.Join(ErrIncomplete, err)
	}
	if configured.State != Present && !listed {
		return Field[bool]{}, nil
	}
	// A management context can name a VRF without establishing which
	// interfaces belong to it. Count agreement cannot replace that evidence.
	complete := covered && (configured.State != Present || configured.Value == count)
	if complete && v.id == "layer3.extreme" && v.contextual {
		return Field[bool]{}, nil
	}
	return Field[bool]{State: Present, Value: complete}, nil
}
