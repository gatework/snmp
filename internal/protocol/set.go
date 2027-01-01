package protocol

import (
	"bytes"
	"context"
	"fmt"
	"math"
	"net"

	"github.com/gosnmp/gosnmp"

	"github.com/gatework/snmp/internal/model"
)

// SetAttempt reports whether a single SET batch reached the socket.
type SetAttempt struct {
	remaining int
	attempted bool
}

// Attempted reports whether a socket write was attempted. Even an error
// from the socket leaves the actual state uncertain until reconciliation.
func (a SetAttempt) Attempted() bool { return a.attempted }

// Set submits a validated change in one PDU. A timeout leaves the outcome
// unknown and must be resolved by a separate read. No SET retry is allowed.
func (r *Reader) Set(ctx context.Context, bindings []model.VarBind) error {
	_, err := r.SetOnce(ctx, bindings, len(bindings))
	return err
}

// SetOnce reserves remaining requests for mandatory reads and returns a
// detached result. A reported attempt must never be retried automatically.
func (r *Reader) SetOnce(ctx context.Context, bindings []model.VarBind, remaining int) (SetAttempt, error) {
	attempt := SetAttempt{remaining: remaining}
	if remaining < len(bindings) {
		return attempt, model.ErrMalformed
	}
	err := r.set(ctx, bindings, &attempt)
	return attempt, err
}

func (r *Reader) set(ctx context.Context, bindings []model.VarBind, attempt *SetAttempt) error {
	if !r.writes {
		return model.ErrUnsupported
	}
	if len(bindings) == 0 || len(bindings) > gosnmp.MaxOids {
		return model.ErrMalformed
	}
	pdus := make([]gosnmp.SnmpPDU, 0, len(bindings))
	seen := make(map[string]struct{}, len(bindings))
	for _, vb := range bindings {
		pdu, err := setPDU(vb)
		if err != nil {
			return err
		}
		if _, ok := seen[pdu.Name]; ok {
			return model.ErrMalformed
		}
		seen[pdu.Name] = struct{}{}
		pdus = append(pdus, pdu)
	}
	p, err := r.exchange(r.WithBudget(ctx), attempt, func(s *gosnmp.GoSNMP) (*gosnmp.SnmpPacket, error) {
		if s.Version == gosnmp.Version3 {
			// Preflight must have discovered the engine through a read.
			usm, ok := s.SecurityParameters.(*gosnmp.UsmSecurityParameters)
			if !ok || usm.AuthoritativeEngineID == "" {
				return nil, model.ErrIncomplete
			}
		}
		return s.Set(pdus)
	})
	if err != nil {
		return err
	}
	return verifyResponse(p, pdus)
}

func verifyResponse(p *gosnmp.SnmpPacket, want []gosnmp.SnmpPDU) error {
	if p == nil || p.PDUType != gosnmp.GetResponse {
		return model.ErrMalformed
	}
	if p.Error != gosnmp.NoError {
		return fmt.Errorf("SET at index %d: %w: %v", p.ErrorIndex, ErrProtocolRejected, p.Error)
	}
	if p.ErrorIndex != 0 || len(p.Variables) != len(want) {
		return model.ErrMalformed
	}
	for i, v := range p.Variables {
		if v.Type != want[i].Type {
			return model.ErrMalformed
		}
		got, err := Convert(v)
		if err != nil {
			return err
		}
		expected, err := Convert(want[i])
		if err != nil {
			return err
		}
		g, w := got.Value, expected.Value
		if got.OID != expected.OID || g.Int != w.Int || g.Uint != w.Uint || g.OID != w.OID || !bytes.Equal(g.Bytes, w.Bytes) {
			return model.ErrMalformed
		}
	}
	return nil
}

func setPDU(vb model.VarBind) (gosnmp.SnmpPDU, error) {
	oid, err := model.ParseOID(string(vb.OID))
	if err != nil {
		return gosnmp.SnmpPDU{}, err
	}
	p := gosnmp.SnmpPDU{Name: "." + string(oid)}
	v := vb.Value
	switch v.Kind {
	case model.Integer:
		if v.Int < math.MinInt32 || v.Int > math.MaxInt32 {
			return p, model.ErrMalformed
		}
		p.Type, p.Value = gosnmp.Integer, int(v.Int)
	case model.Unsigned:
		if v.Uint > math.MaxUint32 {
			return p, model.ErrMalformed
		}
		p.Type, p.Value = gosnmp.Gauge32, uint32(v.Uint)
	case model.Octets:
		if len(v.Bytes) > math.MaxUint16 {
			return p, model.ErrMalformed
		}
		p.Type, p.Value = gosnmp.OctetString, bytes.Clone(v.Bytes)
	case model.ObjectID:
		value, err := model.ParseOID(string(v.OID))
		if err != nil {
			return p, err
		}
		p.Type, p.Value = gosnmp.ObjectIdentifier, "."+string(value)
	case model.Address:
		if len(v.Bytes) != net.IPv4len {
			return p, model.ErrMalformed
		}
		p.Type, p.Value = gosnmp.IPAddress, net.IP(v.Bytes).String()
	case model.Missing, model.UnknownKind:
		return p, model.ErrMalformed
	default:
		return p, model.ErrUnsupported
	}
	if v.BERType != 0 && v.BERType != uint8(p.Type) {
		return p, model.ErrMalformed
	}
	return p, nil
}
