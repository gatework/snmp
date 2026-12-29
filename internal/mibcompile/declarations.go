package mibcompile

import (
	"fmt"
	"strings"

	smi "github.com/golangsnmp/gomib/mib"
	"github.com/golangsnmp/gomib/syntax"
)

// A resolved node has one preferred name, even when several registrations
// share the same OID. Preserve each actual declaration from the source tree.
// Track the declared parent and ordered references before following resolved nodes.
type declarations struct {
	registrations []string
	aliases       map[string]string
	occurrences   map[string]int
	parents       map[string]string
	augments      map[string]string
	indexes       map[string][]indexRef
}

type indexRef struct {
	name    string
	implied bool
}

func readDeclarations(b []byte, m *smi.Module) (declarations, error) {
	info := declarations{occurrences: map[string]int{}, parents: map[string]string{}, augments: map[string]string{}, indexes: map[string][]indexRef{}}
	if m.IsBase() {
		for sym := range m.Definitions() {
			if n := sym.Node(); n != nil && n.Kind() == smi.KindNode {
				info.registrations = append(info.registrations, sym.Name())
			}
		}
		return info, nil
	}
	text := func(t syntax.SyntaxToken) string { return string(b[t.Span.Start:t.Span.End]) }
	f, _ := syntax.Parse(b)
	if f != nil {
		matched := false
		for _, mod := range f.Modules {
			if text(mod.Name) != m.Name() {
				continue
			}
			if matched {
				return info, fmt.Errorf("duplicate module %s in %s", m.Name(), m.SourcePath())
			}
			matched = true
			info.populate(mod.Body, text)
		}
		if matched {
			return info, nil
		}
	}
	return info, fmt.Errorf("cannot re-read declarations in %s", m.SourcePath())
}

func (info *declarations) populate(nodes []syntax.DefinitionNode, text func(syntax.SyntaxToken) string) {
	info.aliases = make(map[string]string)
	registered := make(map[string]string)
	for _, n := range nodes {
		var name string
		switch v := n.(type) {
		case *syntax.ObjectTypeNode:
			name = text(v.Name)
			info.occurrences[name]++
			if v.Oid != nil && len(v.Oid.Components) > 1 {
				parent := v.Oid.Components[len(v.Oid.Components)-2]
				info.parents[name] = text(parent.Name)
			}
			if v.Augments != nil {
				info.augments[name] = text(v.Augments.Target)
			}
			if v.Index != nil {
				for _, x := range v.Index.Items {
					info.indexes[name] = append(info.indexes[name], indexRef{text(x.Object), !x.Implied.IsZero()})
				}
			}
			continue
		case *syntax.ValueAssignmentNode:
			name = text(v.Name)
			if key := oidExpression(v.Oid, text); key != "" {
				if first := registered[key]; first != "" {
					info.aliases[name] = first
				} else {
					registered[key] = name
				}
			}
		case *syntax.ObjectIdentityNode:
			name = text(v.Name)
		case *syntax.ModuleIdentityNode:
			name = text(v.Name)
		default:
			continue
		}
		info.occurrences[name]++
		info.registrations = append(info.registrations, name)
	}
}

// Only reuse a resolved registration for an identical assignment expression
// in the very same module. Comparing parsed tokens ignores comments and space.
func oidExpression(n *syntax.OidValueNode, text func(syntax.SyntaxToken) string) string {
	if n == nil || n.RBrace.IsZero() {
		return ""
	}
	var b strings.Builder
	for _, arc := range n.Components {
		b.WriteString(text(arc.Module) + "." + text(arc.Name) + "(" + text(arc.Number) + ") ")
	}
	return b.String()
}

func qualified(o *smi.Object) string { return o.Module().Name() + "::" + o.Name() }

func declaredParent(o, parent *smi.Object, all map[string]declarations) bool {
	return declaredRef(o, all[o.Module().Name()].parents[o.Name()], parent, all)
}

// Match references to the module that declared or explicitly imported the
// symbol. Equal OIDs or equal index arity alone do not prove object identity.
func declaredRef(from *smi.Object, name string, target *smi.Object, all map[string]declarations) bool {
	if target == nil || target.Module() == nil || target.Name() != name {
		return false
	}
	owner := from.Module()
	if !owner.DefinesSymbol(name) {
		owner = owner.ImportSource(name)
	}
	return owner == target.Module() && all[owner.Name()].occurrences[name] == 1
}

func checkIndex(row *smi.Object, all map[string]declarations, indexes []smi.IndexEntry) error {
	seen := make(map[*smi.Object]bool)
	for row != nil && row.Module() != nil && !seen[row] {
		seen[row] = true
		info := all[row.Module().Name()]
		if info.occurrences[row.Name()] != 1 {
			return fmt.Errorf("ambiguous row %s", row.Name())
		}
		if refs, ok := info.indexes[row.Name()]; ok {
			if len(refs) != len(indexes) {
				return fmt.Errorf("partial INDEX for %s", row.Name())
			}
			for i, x := range indexes {
				if refs[i].implied != x.Implied || !declaredRef(row, refs[i].name, x.Object, all) {
					return fmt.Errorf("unverified INDEX %s in %s", refs[i].name, row.Name())
				}
			}
			return nil
		}
		if !declaredRef(row, info.augments[row.Name()], row.Augments(), all) {
			return fmt.Errorf("unverified AUGMENTS for %s", row.Name())
		}
		row = row.Augments()
	}
	return fmt.Errorf("unverified INDEX")
}
