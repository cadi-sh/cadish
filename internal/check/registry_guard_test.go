package check

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"strings"
	"testing"
)

// packageFuncDecls parses every non-test .go file in the package directory and returns
// the top-level function declarations keyed by name. It is the shared source-scan that
// the two meta-guards below reflect over — the same technique the conformance
// coverage-gate uses to make a drift class fail the build instead of going unnoticed.
func packageFuncDecls(t *testing.T) (map[string]*ast.FuncDecl, *token.FileSet) {
	t.Helper()
	fset := token.NewFileSet()
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("read package dir: %v", err)
	}
	funcs := map[string]*ast.FuncDecl{}
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		for _, decl := range f.Decls {
			fd, ok := decl.(*ast.FuncDecl)
			if !ok || fd.Recv != nil {
				continue
			}
			funcs[fd.Name.Name] = fd
		}
	}
	return funcs, fset
}

// referencedIdents returns the set of identifier names that appear ANYWHERE in
// registry.go. A detector/validator is "registered" iff its function name is referenced
// there (the registry closures name the function they wrap). Helpers referenced only by
// their caller in other files are therefore correctly seen as unregistered.
func referencedIdents(t *testing.T) map[string]bool {
	t.Helper()
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "registry.go", nil, 0)
	if err != nil {
		t.Fatalf("parse registry.go: %v", err)
	}
	refs := map[string]bool{}
	ast.Inspect(f, func(n ast.Node) bool {
		if id, ok := n.(*ast.Ident); ok {
			refs[id.Name] = true
		}
		return true
	})
	return refs
}

// paramsContainType reports whether any parameter of fd has a type whose printed form
// contains want (e.g. "SiteReport" for a *SiteReport param).
func paramsContainType(fd *ast.FuncDecl, want string) bool {
	if fd.Type.Params == nil {
		return false
	}
	for _, field := range fd.Type.Params.List {
		if strings.Contains(typeString(field.Type), want) {
			return true
		}
	}
	return false
}

func typeString(e ast.Expr) string {
	switch t := e.(type) {
	case *ast.StarExpr:
		return "*" + typeString(t.X)
	case *ast.SelectorExpr:
		return typeString(t.X) + "." + t.Sel.Name
	case *ast.Ident:
		return t.Name
	case *ast.ArrayType:
		return "[]" + typeString(t.Elt)
	case *ast.MapType:
		return "map[" + typeString(t.Key) + "]" + typeString(t.Value)
	default:
		return ""
	}
}

// TestEverySiteDetectorRegistered is THE meta-guard against silent detector omission.
//
// Every `detectXxx(… *SiteReport)` function in the package is a site-level config-footgun
// detector. It must be reachable in production, which means either:
//   - it is an entry in the siteRules registry (referenced by name in registry.go), or
//   - it is a documented sub-detector in siteRuleHelpers (invoked by a registered rule).
//
// A detector that is neither — the classic "written, unit-tested, but never wired" bug —
// fails this test. That makes the omission class impossible: adding detectFooBar without
// registering it turns green tests red here, not a silent no-op in the field.
func TestEverySiteDetectorRegistered(t *testing.T) {
	funcs, _ := packageFuncDecls(t)
	refs := referencedIdents(t)

	for name, fd := range funcs {
		if !strings.HasPrefix(name, "detect") {
			continue
		}
		if !paramsContainType(fd, "SiteReport") {
			continue // *Report (file-level) detectors are a different pass, not site rules
		}
		registered := refs[name]
		helper := siteRuleHelpers[name]
		switch {
		case registered && helper:
			t.Errorf("%s is BOTH registered in siteRules and listed in siteRuleHelpers — "+
				"remove it from the helper allow-list", name)
		case !registered && !helper:
			t.Errorf("site detector %s is not wired: add it to the siteRules registry in "+
				"registry.go, or (if it is a sub-detector called by another rule) to "+
				"siteRuleHelpers. Unwired detectors compile and pass their own tests but "+
				"NEVER run in production.", name)
		}
	}

	// Keep the helper allow-list honest: every entry must name a real detectXxx function.
	for name := range siteRuleHelpers {
		if funcs[name] == nil {
			t.Errorf("siteRuleHelpers lists %q but no such function exists — stale entry", name)
		}
	}
}

// TestEveryBlockValidatorRegistered guards the value-validation dispatch the same way:
// every `validateXxxBlock` function must be wired into the directiveValidators registry
// (referenced by name in registry.go). A block validator added to the switch's former
// role without a registry entry would silently never run; here it fails the build.
func TestEveryBlockValidatorRegistered(t *testing.T) {
	funcs, _ := packageFuncDecls(t)
	refs := referencedIdents(t)

	found := 0
	for name := range funcs {
		if !strings.HasPrefix(name, "validate") || !strings.HasSuffix(name, "Block") {
			continue
		}
		found++
		if !refs[name] {
			t.Errorf("block validator %s is not wired into the directiveValidators registry "+
				"in registry.go — it would never run.", name)
		}
	}
	if found == 0 {
		t.Fatal("no validateXxxBlock functions found — the guard's naming assumption broke; " +
			"re-check the block-validator convention")
	}
}
