package driver

import (
	"context"
	"errors"
	"math"

	"github.com/gatework/snmp/internal/model"
	"github.com/gatework/snmp/internal/query"
	"github.com/gatework/snmp/internal/schema"
	"github.com/gatework/snmp/internal/switching"
)

type portNumbering uint8

const (
	bridgeNumber portNumbering = iota
	sonicInterface
	rapidMLT
	extremeInterface
)

func (m portNumbering) valid(n uint32) bool {
	if m == bridgeNumber {
		return n <= math.MaxUint16
	}
	return n <= math.MaxInt32
}

// forwardingPorts keeps the numbering space of a table separate from the
// bridge's mapping. The direction is fixed by the selected platform.
type forwardingPorts struct {
	mode              portNumbering
	ports             numberColumn
	reverse           map[IfIndex]Field[BridgePort]
	interfaces        map[Index]Field[string]
	identity          bool
	aggregates        map[IfIndex]Field[IfIndex]
	aggregateCoverage Completion
}

func (c *Client) forwardingPorts(ctx context.Context, source Symbol) (forwardingPorts, error) {
	ports, err := c.bridgeColumn(ctx, dot1dBasePortIfIndex)
	r := forwardingPorts{ports: ports}
	if source == bridgeFDB {
		return r, err
	}
	switch c.strategy(ctx).switching.platform {
	case "layer3.sonic":
		r.mode = sonicInterface
		indices, indexErr := query.ReadColumn(ctx, c.reader, c.Directory, query.Column[string]{Symbol: ifDescr, Decode: identityDescription})
		r.interfaces = indices.Data
		if ports.Completion == Unsupported && len(ports.Data) == 0 && model.Only(err, ErrUnsupported) {
			err = nil
		}
		r.identity = err == nil && indexErr == nil && indices.Completion == Complete && len(ports.Data) == 0 && (ports.Completion == Complete || ports.Completion == Unsupported)
		err = errors.Join(err, indexErr)
	case "layer3.voss":
		r.mode = rapidMLT
		var mltErr error
		lag := c.lagReader(ctx)
		r.aggregates, mltErr = lag.mltForwarding(ctx)
		r.aggregateCoverage = lag.columns[rapidIndex].Completion
		err = errors.Join(err, mltErr)
	case "layer3.extreme":
		if source == qBridgeFDB {
			return r, err
		}
		r.mode = extremeInterface
	default:
		return r, err
	}

	if ports.Completion == Complete {
		var reverseErr error
		r.reverse, reverseErr = reversePorts(ports.Data, r.mode == sonicInterface)
		err = errors.Join(err, reverseErr)
	}
	return r, err
}

func reversePorts(ports map[Index]Field[uint32], allowZero bool) (map[IfIndex]Field[BridgePort], error) {
	reverse := make(map[IfIndex]Field[BridgePort], len(ports))
	var issue error
	for k, v := range ports {
		parts, err := indexParts(k, 1)
		if err != nil || parts[0] > math.MaxUint16 || parts[0] == 0 && !allowZero || v.State != Present || !portNumber(v.Value) {
			issue = ErrMalformed
			continue
		}
		id := IfIndex(v.Value)
		if _, dup := reverse[id]; dup {
			reverse[id] = Field[BridgePort]{State: Invalid}
			issue = ErrMalformed
		} else {
			reverse[id] = Field[BridgePort]{State: Present, Value: BridgePort(parts[0])}
		}
	}
	return reverse, issue
}

func (r *forwardingPorts) resolve(x *ForwardingEntry) error {
	id := IfIndex(x.RawPort.Value)
	if id == 0 || r.mode == bridgeNumber {
		return switching.ResolvePort(x, r.ports)
	}
	if r.mode == rapidMLT {
		member, ok := r.aggregates[id]
		if !ok {
			// An unseen MLT may share the numeric key of an unrelated bridge port.
			if id > math.MaxUint16 || r.aggregateCoverage != Complete && r.aggregateCoverage != Unsupported {
				return ErrIncomplete
			}
			return switching.ResolvePort(x, r.ports)
		}
		x.Aggregate = Field[IfIndex]{State: Present, Value: id}
		x.Interface = x.Aggregate
		x.DesignatedMember = member
		if member.State != Present {
			x.Port.State = member.State
			return nil
		}
		x.Port = r.reverse[member.Value]
	} else {
		if r.mode == sonicInterface && r.interfaces[numberKey(uint32(id))].State != Present {
			return ErrIncomplete
		}
		x.Interface = Field[IfIndex]{State: Present, Value: id}
		x.Port = r.reverse[id]
		// Community builds expose no bridge map. Only an observed empty
		// table or a clean unsupported result permits an identity mapping.
		if r.identity && id <= math.MaxUint16 {
			x.Port = Field[BridgePort]{State: Present, Value: BridgePort(id)}
		}
	}
	if x.Port.State != Present {
		if x.Port.State == Unknown && r.ports.Completion == Complete {
			x.Port.State = Absent
		}
		return ErrIncomplete
	}
	return nil
}

// Enterprise SONiC numbers its bridge table from zero. Keep this exception
// local to its read provider and still validate all other instances.
type sonicBridge struct{ schema.Catalog }

func (s sonicBridge) Check(sym Symbol, column bool) (func(Index) error, error) {
	check, err := s.Catalog.Check(sym, column)
	if err != nil || !column || (sym != dot1dBasePortIfIndex && sym != dot1qPvid) {
		return check, err
	}
	return func(k Index) error {
		if k == "0" {
			return nil
		}
		return check(k)
	}, nil
}

// An MLT remains the forwarding interface even while all its members
// are down. Only an actual configured member can be its designated port.
func (r *lagReader) mltForwarding(ctx context.Context) (map[IfIndex]Field[IfIndex], error) {
	keys := r.rapidKeys(ctx)
	members := make(map[IfIndex]Field[IfIndex], len(keys))
	for _, k := range SortedIndices(keys) {
		id := r.port(rapidIndex, k).Value
		member := Field[IfIndex]{State: Absent}
		switch {
		case r.columns[rapidDP].Completion != Complete || r.columns[rapidPorts].Completion != Complete:
			member.State = Unknown
		case keys[k] != id:
			member = Field[IfIndex]{State: Present, Value: keys[k]}
		}
		if _, seen := members[id]; seen {
			r.invalid(rapidIndex, k)
			member = Field[IfIndex]{State: Invalid}
		}
		members[id] = member
	}
	if state, err := r.result(); state == Partial {
		if r.columns[rapidIndex].Completion != Complete {
			for id := range members {
				members[id] = Field[IfIndex]{}
			}
		}
		return members, err
	}
	return members, nil
}
