package change

import (
	"context"
	"strings"

	"github.com/gatework/snmp/internal/model"
)

func mapped[T comparable](ctx context.Context, p *planner, key, index string, value T, codes map[T]int64) {
	code, ok := codes[value]
	if !ok {
		p.fail(ErrInvalid)
		return
	}
	p.set(ctx, key, index, integer(code))
}

func (p *planner) port(ctx context.Context, handler string, q Request, index int64) {
	switch handler {
	case "bayhub":
		p.bayhub(ctx, q, index)
	case "c1900":
		i := p.switchPort(ctx, index)
		if q.Action == PortName {
			p.set(ctx, swPortName, i, octets([]byte(q.Text)))
			return
		}
		mapped(ctx, p, swPortFullDuplex, i, q.Duplex, map[model.Duplex]int64{"full": 1, "half": 2, "auto": 3})
	case "c2900":
		i := p.reverse(p.table(ctx, c2900PortIfIndex, false), index)
		if q.Action == PortSpeed {
			mapped(ctx, p, c2900PortAdminSpeed, i, q.Mbps, map[uint32]int64{0: 1, 10: 10000000, 100: 100000000})
			return
		}
		mapped(ctx, p, c2900PortDuplexState, i, q.Duplex, map[model.Duplex]int64{"full": 1, "half": 2, "auto": 3})
	case "c6500":
		mode := p.get(ctx, cvsSwitchMode, "")
		if equal(mode, integer(2)) {
			p.mau(ctx, q)
			return
		}
		p.require(q.MAU == 0, "selected MAU unavailable in stack mode")
		p.require(mode.Kind == model.Missing || equal(mode, integer(1)), "unknown switch mode")
		p.stack(ctx, q, index, true)
	case "stack-auto", "stack":
		p.stack(ctx, q, index, handler != "stack")
	case "mau":
		p.mau(ctx, q)
	case "rapid":
		p.rapidPort(ctx, q)
	default:
		p.fail(model.ErrUnsupported)
	}
}

func (p *planner) bayhub(ctx context.Context, q Request, index int64) {
	id := p.get(ctx, sysObjectID, "")
	const prefix = "1.3.6.1.4.1.45.3."
	family, _, _ := strings.Cut(strings.TrimPrefix(string(id.OID), prefix), ".")
	p.require(id.Kind == model.ObjectID && strings.HasPrefix(string(id.OID), prefix), "missing hub model")
	var bayStack bool
	switch family {
	case "13", "17": // System 5000 / 5005
	case "22", "26", "27", "31", "33", "34":
		bayStack = true
	default:
		p.fail(model.ErrUnsupported)
		return
	}
	boards := p.table(ctx, s5EnPortBrdIndx, false)
	ports := p.table(ctx, s5EnPortIndx, false)
	i := p.unique(boards, func(i string, board int64) bool {
		port, ok := ports[i]
		p.require(ok && port <= 255, "incomplete hub port")
		if bayStack {
			switch board % 5 {
			case 0:
				board /= 5
			case 1:
				board /= 5
				port = 25
			case 2:
				board /= 5
				port = 26
			}
		}
		return board*256+port == index
	}, true)
	mapped(ctx, p, s5EnPortPartStatus, i, q.Enabled, map[bool]int64{true: 2, false: 3})
}

func (p *planner) stack(ctx context.Context, q Request, index int64, checkAuto bool) {
	p.doc.Resolution.Branch = "stack"
	i := p.reverse(p.table(ctx, portIfIndex, false), index)
	if q.Action == PortName {
		p.set(ctx, portName, i, octets([]byte(q.Text)))
		return
	}
	if q.Action == PortSpeed {
		mapped(ctx, p, portAdminSpeed, i, q.Mbps, map[uint32]int64{0: 1, 10: 10000000, 100: 100000000, 1000: 1000000000})
		return
	}
	if q.automatic() {
		if !checkAuto || p.get(ctx, dot3StatsDuplexStatus, q.portIndex()).Kind != model.Integer {
			p.fail(model.ErrUnsupported)
			return
		}
	}
	mapped(ctx, p, portDuplex, i, q.Duplex, map[model.Duplex]int64{"half": 1, "full": 2, "auto": 4})
}

func (p *planner) rapidPort(ctx context.Context, q Request) {
	if q.automatic() {
		p.set(ctx, rcPortAutoNegotiate, q.portIndex(), integer(1))
		return
	}
	mode := p.numeric(ctx, rcPortAutoNegotiate, q.portIndex())
	p.require(mode == 1 || mode == 2, "unknown negotiation mode")
	if mode == 1 {
		p.set(ctx, rcPortAutoNegotiate, q.portIndex(), integer(2))
	}
	if q.Action == PortDuplex {
		mapped(ctx, p, rcPortAdminDuplex, q.portIndex(), q.Duplex, map[model.Duplex]int64{"full": 2, "half": 1})
		return
	}
	mapped(ctx, p, rcPortAdminSpeed, q.portIndex(), q.Mbps, map[uint32]int64{
		10: 1, 100: 2, 1000: 3, 10000: 4, 40000: 5, 100000: 6, 25000: 7,
	})
}

// Compose a new MAU type from speed and duplex, preserving the dimension
// the caller did not change. Never guess an unknown setting.
func (p *planner) mau(ctx context.Context, q Request) {
	p.doc.Resolution.Branch = "mau"
	index := p.mediaIndex(ctx, q)
	auto := p.numeric(ctx, ifMauAutoNegAdminStatus, index)
	p.require(auto == 1 || auto == 2, "unknown MAU negotiation mode")
	if q.automatic() {
		p.set(ctx, ifMauAutoNegAdminStatus, index, integer(1))
		return
	}
	current := p.get(ctx, ifMauDefaultType, index)
	speed, duplex := mediaType(current)
	if q.Action == PortSpeed {
		speed = q.Mbps
	} else {
		duplex = q.Duplex
	}
	pair, ok := mediaCodes[speed]
	if !ok || (duplex != "half" && duplex != "full") {
		p.fail(ErrInvalid)
		return
	}
	code := pair[0]
	if duplex == "full" {
		code = pair[1]
	}
	p.mediaField(ctx, ifMauDefaultType, index, model.Value{Kind: model.ObjectID, OID: model.OID(mediaPrefix + code)})
	p.mediaField(ctx, ifMauAutoNegAdminStatus, index, integer(2))
}

const mediaPrefix = "1.3.6.1.2.1.26.4."

var mediaCodes = map[uint32][2]string{10: {"10", "11"}, 100: {"15", "16"}, 1000: {"29", "30"}}

func mediaType(v model.Value) (uint32, model.Duplex) {
	if v.Kind != model.ObjectID {
		return 0, ""
	}
	for mbps, pair := range mediaCodes {
		switch string(v.OID) {
		case mediaPrefix + pair[0]:
			return mbps, "half"
		case mediaPrefix + pair[1]:
			return mbps, "full"
		}
	}
	return 0, ""
}

// Forced media requires both a default type and disabled negotiation. An
// already-correct field is a reviewed invariant, never a redundant SET.
func (p *planner) mediaField(ctx context.Context, key, index string, expected model.Value) {
	a := p.assign(ctx, key, index, expected)
	if p.err != nil {
		return
	}
	if equal(a.Before, a.After) {
		p.doc.Effects = append(p.doc.Effects, Effect{Key: key, Index: index, OID: a.OID, Expected: expected})
		return
	}
	p.add(a)
}

func (q Request) automatic() bool {
	return q.Action == PortSpeed && q.Mbps == 0 || q.Action == PortDuplex && q.Duplex == "auto"
}
