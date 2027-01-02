package snmp

import (
	"context"
	"errors"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/gatework/snmp/internal/catalog"
	"github.com/gatework/snmp/internal/mib"
	"github.com/gatework/snmp/internal/model"
	"github.com/gatework/snmp/internal/profile"
	"github.com/gatework/snmp/internal/query"
)

// MethodSchema describes the normalized value and its business index.
type MethodSchema = profile.Schema

// MethodSource identifies a read algorithm or a validated MIB mapping.
type MethodSource = profile.Source

// MethodRow contains a normalized value and its original observation. Index
// is the business key. SourceIndex always belongs to Symbol's table. A native
// derivation with no single raw value leaves Raw unknown.
type MethodRow = profile.Row

// MethodDescriptor is a detached, offline description of one read method.
// Tables return sparse cells identified by both Index and Symbol.
type MethodDescriptor struct {
	Name, Kind, Rule, Origin string
	Exact, Prefix            Index
	Schema                   MethodSchema
	Objects                  []MIBObject
	Sources                  []MethodSource
	Merge, FallbackOnEmpty   bool
}

// MethodCheck separates a completed observation from actual positive evidence.
// A complete empty walk does not establish support or non-support.
type MethodCheck struct {
	Completion Completion
	Observed   bool
	Rows       int
}

// MethodQuery requests a business method, MIB name or numeric OID. Exact
// and Prefix select a row or an index subtree. An OID that already names
// an instance cannot take an additional selector.
type MethodQuery struct {
	Name          string
	Exact, Prefix Index
}

// Methods resolves read capabilities within one stable device view.
type Methods struct{ device *Device }

// Methods selects the device's read-only method directory.
func (d *Device) Methods() Methods { return Methods{d} }

// Names enumerates business names. Enumerate native MIBs separately via
// Catalog.Modules and Catalog.Symbols to avoid expanding the entire archive.
func (m Methods) Names() []string { return m.device.engine.MethodNames() }

// Modules lists the active module search path for unqualified symbols.
func (m Methods) Modules() []string {
	return slices.Clone(m.device.modules())
}

// Method is a bound query. It never switches to a newly discovered profile.
type Method struct {
	device *Device
	desc   MethodDescriptor
	trace  *[]MethodAttempt
}

func (m Methods) activeModules() []string {
	enabled := map[string]bool{}
	add := func(s Symbol) {
		if mod, _, ok := strings.Cut(string(s), "::"); ok {
			enabled[mod] = true
		}
	}
	for _, mod := range []string{"SNMPv2-MIB", "IF-MIB", "EtherLike-MIB", "IP-MIB", "BRIDGE-MIB", "Q-BRIDGE-MIB", "LLDP-MIB", "ENTITY-MIB", "MAU-MIB"} {
		enabled[mod] = true
	}
	d := m.device
	for _, mod := range d.engine.ReadProfile.Modules() {
		enabled[mod] = true
	}
	caps := d.Capabilities()
	add(caps.BridgeVLAN)
	reads := caps.Reads
	addSources := func(strategy ReadStrategy) {
		for _, source := range strategy.Sources {
			add(source)
		}
	}
	for _, strategy := range []ReadStrategy{
		reads.PortIdentity, reads.Authentication, reads.Power,
		reads.VLANs, reads.PVID, reads.Memberships, reads.Forwarding,
		reads.Addresses, reads.BGPPeers, reads.OSPFNeighbors, reads.OSPFv3Neighbors,
		reads.Entities, reads.Radios, reads.SSIDs, reads.Services,
		reads.ADSLChannels, reads.DOCSISHeadend, reads.CableModem,
	} {
		addSources(strategy)
	}
	for _, strategy := range reads.Neighbors {
		addSources(strategy)
	}
	ids := d.Providers()
	if ids == nil {
		ids = make(map[string]string)
	}
	ids["native"] = d.Profile().Driver
	for _, id := range ids {
		for _, key := range catalog.Inputs(id) {
			if b, ok := catalog.LookupIn(id, key, d.Catalog()); ok {
				add(Symbol(b.Symbol))
			}
		}
	}
	for _, name := range m.Names() {
		if desc, err := d.engine.Business(name); err == nil {
			for _, s := range desc.Sources {
				add(s.Symbol)
				add(s.IndexBy)
			}
		}
	}
	return slices.Sorted(maps.Keys(enabled))
}

// Describe returns a deep copy of the method's metadata.
func (m Method) Describe() MethodDescriptor { return m.desc.clone() }

func (d MethodDescriptor) clone() MethodDescriptor {
	d.Objects = slices.Clone(d.Objects)
	for i, obj := range d.Objects {
		d.Objects[i] = mib.Clone(obj)
	}
	d.Sources = slices.Clone(d.Sources)
	for i := range d.Sources {
		d.Sources[i].Enum = maps.Clone(d.Sources[i].Enum)
	}
	return d
}

// Read observes the bound selection. With no selection a column or table
// returns all accessible rows.
func (m Method) Read(ctx context.Context) (Sample[[]MethodRow], error) {
	return m.run(ctx, m.selection())
}

// At performs an exact instance query, never implicitly widening a miss.
func (m Method) At(ctx context.Context, index Index) (Sample[[]MethodRow], error) {
	if index == "" || m.selection() != (query.Selection{}) {
		return Sample[[]MethodRow]{}, ErrMalformed
	}
	return m.run(ctx, query.Selection{Exact: index})
}

// Prefix reads rows under a complete sequence of leading INDEX components.
func (m Method) Prefix(ctx context.Context, index Index) (Sample[[]MethodRow], error) {
	if index == "" || m.selection() != (query.Selection{}) {
		return Sample[[]MethodRow]{}, ErrMalformed
	}
	return m.run(ctx, query.Selection{Prefix: index})
}

// Check explicitly observes this method within the caller's read budget.
func (m Method) Check(ctx context.Context) (MethodCheck, error) {
	sample, err := m.Read(ctx)
	out := MethodCheck{Completion: sample.Completion, Rows: len(sample.Data)}
	out.Observed = slices.ContainsFunc(sample.Data, func(row MethodRow) bool { return row.Value.State == Present })
	return out, err
}

func (m Method) selection() query.Selection {
	return query.Selection{Exact: m.desc.Exact, Prefix: m.desc.Prefix}
}

// At and Prefix supply the selector after binding. Check all candidates
// before running any of them, just as Bind does for a full MethodQuery.
func (m Method) validateSelection(sel query.Selection) error {
	if sel == m.selection() {
		return nil
	}
	if m.desc.Kind == "business" {
		return m.device.engine.CheckBusiness(m.desc.Name, sel)
	}
	for _, src := range m.desc.Sources {
		if err := query.CheckLeaf(m.device.Catalog(), src.Symbol, sel); err != nil {
			return err
		}
	}
	return nil
}

func (m Method) run(ctx context.Context, sel query.Selection) (Sample[[]MethodRow], error) {
	var out Sample[[]MethodRow]
	if m.device == nil {
		return out, ErrMalformed
	}
	engine := m.device.engine
	if err := engine.CheckOpen(ctx); err != nil {
		return out, err
	}
	if err := m.validateSelection(sel); err != nil {
		return out, err
	}
	reader := engine.MethodReader(m.trace)
	if m.desc.Kind == "business" {
		return reader.ReadBusiness(ctx, m.desc.Name, sel)
	}
	ctx = engine.DirectObservation(ctx)
	out.ObservedAt = engine.ObservationTime(ctx)
	var issues []error
	for i, src := range m.desc.Sources {
		col, err := reader.ReadLeaf(ctx, src.Symbol, sel)
		if i == 0 {
			out.Completion = col.Completion
		}
		if out.Completion != col.Completion {
			out.Completion = Partial
		}
		if err != nil {
			issues = append(issues, err)
		}
		for _, k := range SortedIndices(col.Data) {
			field := col.Data[k]
			raw := field
			field = profile.Normalize(raw, query.LeafKind(m.desc.Objects[i].Type))
			out.Data = append(out.Data, MethodRow{Index: k, SourceIndex: k, Symbol: src.Symbol, Raw: raw, Value: field})
		}
		if cancel := ctx.Err(); cancel != nil {
			if !errors.Is(err, cancel) {
				issues = append(issues, cancel)
			}
			if i+1 < len(m.desc.Sources) {
				out.Completion = Partial
			}
			break
		}
	}
	if len(issues) > 0 && len(m.desc.Sources) > 1 && (out.Completion != Unsupported || len(out.Data) > 0) {
		out.Completion = Partial
		issues = append(issues, model.ErrIncomplete)
	}
	return out, errors.Join(issues...)
}

// MethodReport paginates a host-authorized projection of a method result.
// The host chooses which fields are safe for its audience.
func MethodReport(operation, filter string, at time.Time, status Completion, rows []ResultRow) Report {
	frozen := make([]ResultRow, len(rows))
	for i, row := range rows {
		frozen[i] = row.clone()
	}
	return Report{snapshot: &CollectionSnapshot{observed: at}, operation: operation, filter: filter, status: status, seek: pageRows(frozen, ResultRow.clone)}
}
