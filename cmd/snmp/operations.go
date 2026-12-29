package main

import (
	"errors"
	"net"
	"net/netip"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/gatework/snmp"
)

const (
	maxPlanBytes  = 1 << 20
	defaultDevice = "edge-01"
)

// Shared operations can only use offline assets. Batch execution is CLI-only.
type operation struct {
	name, description string
	fields            []string
	required          []string
	exclusive         []string
}

func operations() []operation {
	page := []string{"device", "limit", "cursor"}
	port := slices.Concat(page, []string{"if_index", "port"})
	method := slices.Concat(page, []string{"name"})
	return []operation{
		{name: "mib.inspect", description: "Inspect a qualified MODULE::object definition without reading the device.", fields: slices.Concat(page, []string{"symbol"}), required: []string{"symbol"}},
		{name: "method.list", description: "List available business methods and example MIB leaves.", fields: page},
		{name: "method.describe", description: "Describe a method, its sources and its index without device reads.", fields: method, required: []string{"name"}},
		{name: "method.check", description: "Check one method against the authorized offline recording.", fields: []string{"device", "name"}, required: []string{"name"}},
		{name: "method.read", description: "Read a method, optionally restricted by exact index or prefix.", fields: slices.Concat(method, []string{"index", "prefix"}), required: []string{"name"}},
		{name: "device.inventory", description: "List assets from the offline device snapshot.", fields: page},
		{name: "device.collect", description: "Collect a fresh snapshot of the authorized offline device.", fields: page},
		{name: "port.counters", description: "Show authorized frozen IF-MIB readings on edge-01 (v2 only).", fields: slices.Concat(page, []string{"if_index"})},
		{name: "port.rates", description: "Show authorized frozen rate comparisons and uncertainty on edge-01 (v2 only).", fields: slices.Concat(page, []string{"if_index"})},
		{name: "port.observe", description: "Inspect one interface by index or exact port key.", fields: port, exclusive: []string{"if_index", "port"}},
		{name: "port.issues", description: "Report interface issues for the device or a selected port.", fields: port},
		{name: "mac.list", description: "List observed forwarding entries, including unresolved mappings.", fields: page},
		{name: "binding.list", description: "List ARP and neighbor discovery observations.", fields: page},
		{name: "node.locate", description: "Locate an endpoint by MAC or IP, retaining candidate evidence.", fields: slices.Concat(page, []string{"mac", "ip"}), exclusive: []string{"mac", "ip"}},
		{name: "change.preview", description: "Preview a port alias change without applying it.", fields: []string{"device", "if_index", "alias"}, required: []string{"if_index", "alias"}},
		{name: "plan.review", description: "Review a versioned change plan offline without approving it.", fields: []string{"plan"}, required: []string{"plan"}},
	}
}

func (op operation) counterTool() bool {
	return op.name == "port.counters" || op.name == "port.rates"
}

func lookupOperation(name string) (operation, bool) {
	return findOperation(operations(), name)
}

func findOperation(ops []operation, name string) (operation, bool) {
	for _, op := range ops {
		if op.name == name {
			return op, true
		}
	}
	return operation{}, false
}

func (op operation) validate(a arguments, seen map[string]bool) error {
	for _, key := range op.required {
		if !seen[key] {
			return errors.New("missing " + key)
		}
	}
	if len(op.exclusive) == 2 && seen[op.exclusive[0]] == seen[op.exclusive[1]] {
		return errors.New("provide exactly one of " + strings.Join(op.exclusive, ", "))
	}
	switch {
	case seen["symbol"] && (!validText(a.Symbol) || !strings.Contains(a.Symbol, "::")):
		return errors.New("expected a qualified MODULE::object")
	case seen["name"] && !validText(a.Name):
		return errors.New("expected a method name")
	case seen["index"] && seen["prefix"]:
		return errors.New("choose either index or prefix")
	case seen["index"] && !validSuffix(a.Index), seen["prefix"] && !validSuffix(a.Prefix):
		return errors.New("expected a canonical dotted index")
	case seen["device"] && !validText(a.Device):
		return errors.New("invalid device identifier")
	case seen["limit"] && (a.Limit < 1 || a.Limit > 100):
		return errors.New("limit must be between 1 and 100")
	case seen["cursor"] && !validText(a.Cursor):
		return errors.New("invalid cursor")
	case seen["if_index"] && (a.IfIndex == 0 || a.IfIndex > 2147483647):
		return errors.New("if_index must be between 1 and 2147483647")
	case seen["port"] && (!validText(a.Port) || seen["if_index"]):
		return errors.New("port requires a nonempty exact key and excludes if_index")
	case seen["alias"] && !validText(a.Alias):
		return errors.New("alias must contain printable text")
	}
	if seen["ip"] {
		if ip, err := netip.ParseAddr(a.IP); err != nil || ip.Zone() != "" {
			return errors.New("invalid IPv4 or IPv6 address")
		}
	}
	if seen["mac"] {
		if mac, err := net.ParseMAC(a.MAC); err != nil || len(mac) != 6 {
			return errors.New("invalid Ethernet MAC address")
		}
	}
	return nil
}

func validText(s string) bool {
	return strings.TrimSpace(s) != "" && utf8.ValidString(s) && strings.IndexFunc(s, unicode.IsControl) < 0
}

// The bound method validates the full INDEX layout and remaining OID space.
func validSuffix(k snmp.Index) bool {
	s := "1.3." + string(k)
	o, err := snmp.ParseOID(s)
	return err == nil && string(o) == s
}
