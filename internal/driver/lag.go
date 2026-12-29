package driver

import (
	"context"
	"errors"
	"math"

	"github.com/gatework/snmp/internal/switching"
)

const (
	lagMIB               = "IEEE8023-LAG-MIB::dot3adAgg"
	actorSystem   Symbol = lagMIB + "ActorSystemID"
	actorKey      Symbol = lagMIB + "ActorOperKey"
	partnerSystem Symbol = lagMIB + "PartnerSystemID"
	partnerKey    Symbol = lagMIB + "PartnerOperKey"
	memberSystem  Symbol = lagMIB + "PortPartnerOperSystemID"
	memberKey     Symbol = lagMIB + "PortPartnerOperKey"
	selectedID    Symbol = lagMIB + "PortSelectedAggID"
	lagBitmap     Symbol = lagMIB + "PortListPorts"
)

type lagReader struct {
	*projection

	client    *Client
	policy    switching.Profile
	available bool
	links     switching.Attachments
}

func (c *Client) lagReader(ctx context.Context) *lagReader {
	return &lagReader{client: c, policy: c.strategy(ctx).switching.Profile, projection: &projection{
		reader: c.reader, observed: c.SnapshotTime(), columns: make(map[Symbol]Sample[map[Index]Field[Value]]),
	}}
}

// Each column belongs to this single operation. A missing optional table
// remains unknown. Transport and decoding failures survive enrichment.
func (r *lagReader) col(ctx context.Context, sym Symbol) map[Index]Field[Value] {
	if col, ok := r.columns[sym]; ok {
		return col.Data
	}
	r.client.loadNative(ctx, r.projection, sym)
	col := r.columns[sym]
	if len(r.columns) == 1 && !col.ObservedAt.IsZero() {
		r.observed = col.ObservedAt
	}
	if col.Completion != Unsupported {
		r.available = true
	}
	return col.Data
}

func (r *lagReader) result() (Completion, error) {
	if r.rowIssue != nil || len(r.issues) > 0 {
		return Partial, errors.Join(ErrIncomplete, r.rowIssue, errors.Join(r.issues...))
	}
	if !r.available {
		return Unsupported, ErrUnsupported
	}
	return Complete, nil
}

func lagGroup(groups map[IfIndex]*switching.LAG, id IfIndex) *switching.LAG {
	g := groups[id]
	if g == nil {
		g = &switching.LAG{Interface: id, Members: make(map[IfIndex]switching.LAGPartner)}
		groups[id] = g
	}
	return g
}

func lagMAC(v Value) ([6]byte, error) {
	mac, err := MAC(v)
	if err != nil {
		return [6]byte{}, err
	}
	return [6]byte(mac), nil
}

func lagKey(v Value) (uint16, error) {
	n, err := unsigned32(v)
	if err != nil || n > math.MaxUint16 {
		return 0, ErrMalformed
	}
	return uint16(n), nil
}

func (r *lagReader) identity(ctx context.Context, system, key Symbol, k Index) switching.LAGPartner {
	r.col(ctx, system)
	mac := cell(r.projection, system, k, lagMAC)
	if system != actorSystem {
		if mac.State == Present && mac.Value == [6]byte{} {
			mac.State = Absent
		}
		if mac.State != Present {
			return switching.LAGPartner{System: mac, Key: Field[uint16]{State: mac.State}}
		}
	}
	r.col(ctx, key)
	return switching.LAGPartner{System: mac, Key: cell(r.projection, key, k, lagKey)}
}

// Aggregation uses the same member selection as LinkGroups and adds partner
// and multi-chassis facts only when requested by the richer query.
func (c *Client) Aggregation(ctx context.Context) (Sample[switching.Aggregation], error) {
	ctx = c.Observation(ctx)
	if err := c.CheckOpen(ctx); err != nil {
		return Sample[switching.Aggregation]{}, err
	}
	r := c.lagReader(ctx)
	data := switching.Aggregation{Groups: make(map[IfIndex]*switching.LAG), Domains: make(map[string]switching.MLAGDomain)}
	for _, link := range r.members(ctx) {
		g := lagGroup(data.Groups, link.Interface)
		g.Source = link.Source
		for _, id := range link.Members {
			g.Members[id] = r.identity(ctx, memberSystem, memberKey, numberKey(uint32(id)))
		}
	}
	r.identities(ctx, data.Groups)
	r.enrich(ctx, data)
	state, err := r.result()
	return Sample[switching.Aggregation]{Data: data, Completion: state, ObservedAt: r.observed}, err
}

func (r *lagReader) identities(ctx context.Context, groups map[IfIndex]*switching.LAG) {
	actors := r.col(ctx, actorSystem)
	keys := r.aggregators(ctx, actors)
	preferred := make(map[IfIndex]bool)
	for _, k := range SortedIndices(actors) {
		id, err := ParseIfIndex(k)
		if err != nil {
			r.invalid(actorSystem, k)
			continue
		}
		if keys[id] != 0 {
			id = keys[id]
		}
		attached := IfIndex(r.number(dot3adAggPortAttachedAggID, k).Value)
		ready := attached == 0 || attached == id
		if preferred[id] || !ready && groups[id] == nil {
			continue
		}
		g := lagGroup(groups, id)
		if !ready && g.Actor.System.State == Present {
			continue
		}
		g.Actor = r.identity(ctx, actorSystem, actorKey, k)
		g.Partner = r.identity(ctx, partnerSystem, partnerKey, k)
		g.LACP = g.Partner.System.State == Present
		preferred[id] = ready
	}
}
