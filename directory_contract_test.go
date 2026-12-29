package snmp_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"strings"
	"testing"
)

// Keep the shared view authoritative. A raw catalog used in a business
// reader skips both extension modules and their module-specific INDEX.
func TestDomainDirectories(t *testing.T) {
	for _, domain := range []string{"driver", "inventory", "wireless", "routing", "ports", "neighbors", "switching", "accessline"} {
		paths, err := filepath.Glob(filepath.Join("internal", domain, "*.go"))
		if err != nil || len(paths) == 0 {
			t.Fatal(domain, err)
		}
		for _, path := range paths {
			if strings.HasSuffix(path, "_test.go") {
				continue
			}
			checkDomainFile(t, path)
		}
	}
}

func checkDomainFile(t *testing.T, path string) {
	t.Helper()
	fs := token.NewFileSet()
	file, err := parser.ParseFile(fs, path, nil, parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}
	for _, decl := range file.Decls {
		// Compiling the locked base read plan is independent of any client.
		if v, ok := decl.(*ast.GenDecl); ok && filepath.Base(path) == "methods.go" && len(v.Specs) == 1 {
			if vs, ok := v.Specs[0].(*ast.ValueSpec); ok && vs.Names[0].Name == "nativeRules" {
				continue
			}
		}
		ast.Inspect(decl, func(n ast.Node) bool {
			var expr ast.Expr
			switch x := n.(type) {
			case *ast.CompositeLit:
				expr = x.Type
			case *ast.ValueSpec:
				if len(x.Values) == 0 {
					expr = x.Type
				}
			case *ast.CallExpr:
				expr = x.Fun
			}
			if sel, ok := expr.(*ast.SelectorExpr); ok {
				if pkg, ok := sel.X.(*ast.Ident); ok {
					switch pkg.Name + "." + sel.Sel.Name {
					case "schema.Catalog", "catalog.Lookup", "mib.Lookup", "mib.LookupOID", "indexcodec.Decode":
						t.Errorf("%s: resolve through the current read directory", fs.Position(expr.Pos()))
					}
				}
			}
			return true
		})
	}
}
