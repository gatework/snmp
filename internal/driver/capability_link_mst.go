package driver

import (
	"context"
	"errors"

	"github.com/gatework/snmp/internal/query"
	"github.com/gatework/snmp/internal/switching"
)

const (
	mstPrefix               = "IEEE8021-MSTP-MIB::ieee8021Mstp"
	mstName          Symbol = mstPrefix + "ConfigurationName"
	mstRevision      Symbol = mstPrefix + "RevisionLevel"
	mstDigest        Symbol = mstPrefix + "ConfigurationDigest"
	mstVLAN          Symbol = mstPrefix + "VlanMstId"
	mstVLANv2        Symbol = mstPrefix + "VlanV2MstId"
	ciscoMSTName     Symbol = ciscoSTP + "MSTRegionName"
	ciscoMSTRevision Symbol = ciscoSTP + "SMSTRegionRevision"
	ciscoMSTDigest   Symbol = ciscoSTP + "SMSTConfigDigest"
	ciscoMSTLow      Symbol = ciscoSTP + "SMSTInstanceVlansMapped1k2k"
	ciscoMSTHigh     Symbol = ciscoSTP + "SMSTInstanceVlansMapped3k4k"
)

func decodeDigest(v Value) ([16]byte, error) {
	if v.Kind != Octets || len(v.Bytes) != 16 {
		return [16]byte{}, ErrMalformed
	}
	return [16]byte(v.Bytes), nil
}

func decodeMSTName(v Value) ([]byte, error) {
	if len(v.Bytes) != 32 {
		return nil, ErrMalformed
	}
	return capOctets(v)
}

func decodeMSTRevision(v Value) (uint32, error) {
	n, err := unsigned32(v)
	if err != nil || n > 65535 {
		return 0, ErrMalformed
	}
	return n, nil
}

// MSTRegions returns one IEEE region for each component, or one Cisco region
// for the current management view on devices with that extension.
func (c *Client) MSTRegions(ctx context.Context) (Sample[[]switching.MSTRegion], error) {
	ctx = c.operation(ctx)
	if c.strategy(ctx).switching.CiscoMST {
		return c.ciscoRegion(ctx)
	}
	t := c.nativeProjection(ctx, mstName, mstRevision, mstDigest)
	var rows []switching.MSTRegion
	for _, k := range t.keys() {
		p, err := indexParts(k, 1)
		if err != nil || p[0] == 0 {
			t.invalid(mstName, k)
			continue
		}
		rows = append(rows, switching.MSTRegion{Component: Field[uint32]{Value: p[0], State: Present},
			Name: cell(t, mstName, k, decodeMSTName), Revision: cell(t, mstRevision, k, decodeMSTRevision), Digest: cell(t, mstDigest, k, decodeDigest)})
	}
	return finishProjection(t, rows)
}

func (c *Client) ciscoRegion(ctx context.Context) (Sample[[]switching.MSTRegion], error) {
	out := Sample[[]switching.MSTRegion]{ObservedAt: c.SnapshotTime(), Completion: Complete}
	dir := c.Directory
	name, e1 := query.Get(ctx, c.reader, dir, query.Scalar[[]byte]{Symbol: ciscoMSTName, Decode: func(v Value) ([]byte, error) {
		if len(v.Bytes) > 32 {
			return nil, ErrMalformed
		}
		return capOctets(v)
	}})
	rev, e2 := query.Get(ctx, c.reader, dir, query.Scalar[uint32]{Symbol: ciscoMSTRevision, Decode: unsigned32})
	digest, e3 := query.Get(ctx, c.reader, dir, query.Scalar[[16]byte]{Symbol: ciscoMSTDigest, Decode: decodeDigest})
	if name.State == Present || rev.State == Present || digest.State == Present {
		out.Data = []switching.MSTRegion{{Component: Field[uint32]{State: Absent}, Name: name, Revision: rev, Digest: digest}}
	}
	if err := errors.Join(e1, e2, e3); err != nil {
		out.Completion = Partial
		return out, errors.Join(ErrIncomplete, err)
	}
	return out, nil
}

// MSTAssignments preserves the component namespace and an explicit instance zero.
func (c *Client) MSTAssignments(ctx context.Context) (Sample[[]switching.MSTAssignment], error) {
	ctx = c.operation(ctx)
	if c.strategy(ctx).switching.CiscoMST {
		return c.ciscoAssignments(ctx)
	}
	t := c.nativeProjection(ctx, mstVLANv2)
	v2 := t.columns[t.primary]
	if v2.Completion == Unsupported || v2.Completion == Complete && len(v2.Data) == 0 {
		v1 := c.nativeProjection(ctx, mstVLAN)
		if v1.columns[mstVLAN].Completion != Unsupported {
			t = v1
		}
	}
	var rows []switching.MSTAssignment
	for _, k := range t.keys() {
		p, err := indexParts(k, 2)
		n := t.number(t.primary, k)
		if err != nil || n.State != Present || n.Value > 4095 || t.primary == mstVLAN && (n.Value == 0 || n.Value == 4095) {
			t.invalid(t.primary, k)
			continue
		}
		rows = append(rows, switching.MSTAssignment{
			Component: Field[uint32]{State: Present, Value: p[0]}, VLAN: VLANIndex(p[1]), Instance: n.Value, Source: t.primary,
		})
	}
	return finishProjection(t, rows)
}

func (c *Client) ciscoAssignments(ctx context.Context) (Sample[[]switching.MSTAssignment], error) {
	t := c.nativeProjection(ctx, ciscoMSTLow)
	c.loadNative(ctx, t, ciscoMSTHigh)
	if t.columns[ciscoMSTLow].Completion == Unsupported {
		t.primary = ciscoMSTHigh
		t.observed = t.columns[ciscoMSTHigh].ObservedAt
	}
	var mapping switching.MSTMap
	for _, sym := range []Symbol{ciscoMSTLow, ciscoMSTHigh} {
		for _, k := range SortedIndices(t.columns[sym].Data) {
			p, err := indexParts(k, 1)
			raw := t.raw(sym, k)
			if err != nil || raw.State != Present || raw.Value.Kind != Octets || mapping.Add(p[0], sym == ciscoMSTHigh, raw.Value.Bytes) != nil {
				t.invalid(sym, k)
			}
		}
	}
	return finishProjection(t, mapping.Rows(ciscoMSTLow, ciscoMSTHigh))
}
