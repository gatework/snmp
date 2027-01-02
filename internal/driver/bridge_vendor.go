package driver

import (
	"context"
	"strings"

	"github.com/gatework/snmp/internal/model"
	"github.com/gatework/snmp/internal/switching"
)

// HUAWEI-L2MAM-MIB specifies that hwdbDynFdbTable is populated by
// dynamic MAC learning. Its interface column is an InterfaceIndexOrZero.
func (c *Client) huaweiForwarding(ctx context.Context) (Sample[[]ForwardingEntry], error) {
	fdb, err := c.strategyColumn(ctx, huaweiFDB)
	out := Sample[[]ForwardingEntry]{Completion: fdb.Completion, ObservedAt: fdb.ObservedAt}
	if len(fdb.Data) == 0 {
		return out, err
	}
	reverse, portErr := c.huaweiPorts(ctx)
	sets := make(map[VLANIndex]switching.VLANSet)
	var rowErr error
	for _, k := range SortedIndices(fdb.Data) {
		key, vid, e := huaweiKey(k)
		iface, e2 := unsigned32(fdb.Data[k].Value)
		if e != nil || e2 != nil || iface > 2147483647 {
			rowErr = ErrMalformed
			continue
		}
		vlan := VLANIndex(vid)
		if _, ok := sets[vlan]; !ok {
			sets[vlan] = switching.NewVLANSet(vlan)
		}
		x := ForwardingEntry{Scope: c.scope, Source: huaweiFDB, Index: k, Key: key, VLANs: sets[vlan], RawPort: Field[uint32]{State: Present, Value: iface},
			Status:    Field[switching.FDBStatus]{State: Present, Value: switching.FDBLearned},
			Interface: Field[IfIndex]{Value: IfIndex(iface), State: Present}}
		if iface == 0 {
			x.Interface.State = Absent
			x.Port.State = Absent
		} else {
			x.Port = reverse[IfIndex(iface)]
			if x.Port.State != Present {
				if x.Port.State == Unknown && portErr == nil {
					x.Port.State = Absent
				}
				rowErr = ErrIncomplete
			}
		}
		out.Data = append(out.Data, x)
	}
	return finishForwarding(out, err, portErr, rowErr)
}

func huaweiKey(k Index) (FDBIndex, uint32, error) {
	n := strings.Count(string(k), ".") + 1
	if n < 8 || n > 128 {
		return FDBIndex{}, 0, ErrMalformed
	}
	p, err := indexParts(k, n)
	if err != nil || int(p[7]) != n-8 || p[6] > 4094 {
		return FDBIndex{}, 0, ErrMalformed
	}
	key := FDBIndex{ID: Field[FDBID]{State: Absent}}
	for i, v := range p {
		if i == 6 || i == 7 {
			continue
		}
		if v > 255 {
			return FDBIndex{}, 0, ErrMalformed
		}
		if i < 6 {
			key.MAC[i] = byte(v)
		}
	}
	return key, p[6], nil
}

func (c *Client) huaweiPorts(ctx context.Context) (map[IfIndex]Field[BridgePort], error) {
	raw, err := c.strategyColumn(ctx, huaweiPortIndex)
	vals := make(map[Index]Field[uint32])
	if len(raw.Data) == 0 && (raw.Completion == Unsupported && model.Only(err, ErrUnsupported) || err == nil && raw.Completion == Complete) {
		traceFallback(ctx, huaweiPortIndex, raw.Completion)
		col, e := c.bridgeColumn(ctx, dot1dBasePortIfIndex)
		vals, err = col.Data, e
	} else {
		for k, v := range raw.Data {
			val, e := unsigned32(v.Value)
			if e != nil {
				return nil, e
			}
			vals[k] = Field[uint32]{Value: val, State: v.State}
		}
	}
	if err != nil {
		return nil, err
	}
	return reversePorts(vals, false)
}
