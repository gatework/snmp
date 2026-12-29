package driver

import (
	"context"
	"errors"
	"regexp"
	"strings"

	"github.com/gatework/snmp/internal/query"
)

type ignoreRule struct {
	source   string
	pattern  *regexp.Regexp
	typeName string
}

func (r ignoreRule) match(name, kind string) bool {
	switch r.typeName {
	case "softwareLoopback":
		if kind == r.typeName {
			return true
		}
	case "radioMAC":
		if kind != r.typeName {
			return false
		}
	}
	return r.pattern != nil && r.pattern.MatchString(name)
}

var ignoreRules = func() map[string]ignoreRule {
	m := map[string]ignoreRule{}
	add := func(source, pattern, kind string, ids ...string) {
		rule := ignoreRule{source, regexp.MustCompile(pattern), kind}
		for _, id := range ids {
			m[id] = rule
		}
	}
	add("i_description", `(?i)VE|VID|vc|lp`, "", "layer2.centillion")
	add("i_description", `^(?:(?:gre|gretap|ip6tnl|sit|ip6gre|ifb|teql|soc)\d*|ipsecdummy|miireg)$`, "softwareLoopback", "layer2.fortiap")
	add("i_description", `(?i)lo|empty|PCMCIA`, "", "layer2.orinoco")
	add("i_description", `(?i)CPU Interface`, "", "layer2.ubiquiti")
	add("interfaces", `rptr|lo`, "", "layer3.aironet")
	add("interfaces", `^radio\d+_ssid_id\d+$`, "radioMAC", "layer3.arubainstant")
	add("interfaces", `(?i)\blo\d*\b`, "", "layer3.checkpoint", "layer3.h3c", "layer3.netsnmp", "layer3.packetfront")
	add("interfaces", "@", "", "layer3.cumulus")
	add("interfaces", `(?i)\b(inloopback|console)\d*\b`, "", "layer3.erx", "layer3.huawei")
	add("i_type", `(?i)rs232|tunnel|loopback|\blo\b|null`, "", "layer3.enterasys")
	add("i_description", `(?i)^(802.1Q Encapsulation Tag \d+|VLAN \d+|lo\d+|VirtualRouter\d+)`, "", "layer3.extreme")
	add("interfaces", `(?i)tunnel|loopback|\blo\b|lb|null`, "", "layer3.foundry", "layer3.hp9300", "layer3.ibmgbtor")
	add("interfaces", `(?i)\blo0\b`, "", "layer3.sun")
	return m
}()

// IgnoredPorts applies the active profile's exclusions to a native port snapshot.
// An empty result under the standard profile never hides interfaces.
func (c *Client) IgnoredPorts(ctx context.Context) (Sample[[]IfIndex], error) {
	if e := c.CheckOpen(ctx); e != nil {
		return Sample[[]IfIndex]{}, e
	}
	ctx = c.Observation(ctx)
	r, ok := ignoreRules[c.Provider(ctx, "ports")]
	out := Sample[[]IfIndex]{Completion: Complete, ObservedAt: c.session.SnapshotTime()}
	if !ok {
		return out, nil
	}
	ports, err := c.Interfaces(ctx)
	return c.applyIgnore(ctx, ports, err, r)
}

// IgnoredFor applies the same driver policy to an already validated interface set.
func (c *Client) IgnoredFor(ctx context.Context, ports Sample[[]Interface]) (Sample[[]IfIndex], error) {
	r, ok := ignoreRules[c.Provider(ctx, "ports")]
	if !ok {
		return Sample[[]IfIndex]{Completion: Complete, ObservedAt: ports.ObservedAt}, nil
	}
	return c.applyIgnore(ctx, ports, nil, r)
}

func (c *Client) applyIgnore(ctx context.Context, ports Sample[[]Interface], err error, r ignoreRule) (Sample[[]IfIndex], error) {
	out := Sample[[]IfIndex]{ObservedAt: ports.ObservedAt}
	out.Completion = ports.Completion
	kinds := make(map[IfIndex]string)
	if r.typeName != "" || r.source == "i_type" {
		dir := c.Directory
		obj, _ := dir.Lookup(ifType)
		types, te := query.ReadColumn(ctx, c.reader, dir, query.Column[uint32]{Symbol: ifType, Decode: unsigned32})
		for k, t := range types.Data {
			idx, e := ParseIfIndex(k)
			if e != nil || t.State != Present {
				continue
			}
			for name, n := range obj.Enums {
				if n == int64(t.Value) {
					kinds[idx] = name
					break
				}
			}
		}
		if te != nil {
			err = errors.Join(err, te, ErrIncomplete)
			out.Completion = Partial
		}
	}
	for _, port := range ports.Data {
		label := strings.TrimSpace(port.Description.Value)
		switch r.source {
		case "i_description":
			label = port.Description.Value
		case "i_type":
			label = kinds[port.Index]
		}
		if r.match(label, kinds[port.Index]) {
			out.Data = append(out.Data, port.Index)
		}
	}
	return out, err
}
