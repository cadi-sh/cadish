package check

import (
	"go/ast"
	"go/parser"
	"go/token"
	"testing"

	"github.com/cadi-sh/cadish/internal/cadishfile"
	"github.com/cadi-sh/cadish/internal/pipeline"
)

// catalog_registry_guard_test.go pins check's directive metadata to the authoritative
// pipeline catalog (CAD-59). directivePhase now DERIVES from pipeline.DirectiveSpecs, so
// these guards make the derivation total and the remaining hand-written directive switch
// (directiveUsages) reference only real directives.

// TestDirectivePhaseTranslationTotal proves the pipeline→check phase translation is total:
// every DirectivePhase value the catalog can carry maps to a check Phase, so a directive
// can never silently derive the zero Phase (""). It exercises the actual catalog values, so
// a new DirectivePhase added to a directive row without a translation entry fails here.
func TestDirectivePhaseTranslationTotal(t *testing.T) {
	for _, s := range pipeline.DirectiveSpecs() {
		ph, ok := phaseFromDirectivePhase[s.Phase]
		if !ok {
			t.Errorf("directive %q has pipeline phase %q with NO translation in phaseFromDirectivePhase — "+
				"add the mapping", s.Name, s.Phase)
			continue
		}
		if ph == "" {
			t.Errorf("directive %q translates to the empty check.Phase", s.Name)
		}
		if got := directivePhase[s.Name]; got != ph {
			t.Errorf("directivePhase[%q]=%q but the derivation expects %q", s.Name, got, ph)
		}
	}
	// Every catalog directive must have a phase entry (the derivation covers the whole set).
	if len(directivePhase) != len(pipeline.DirectiveSpecs()) {
		t.Errorf("directivePhase has %d entries but the catalog has %d — the derivation dropped some",
			len(directivePhase), len(pipeline.DirectiveSpecs()))
	}
}

// TestDirectiveUsagesSwitchInCatalog scans the hand-written directiveUsages switch (the
// per-directive matcher-scope extractor — deliberately NOT collapsed into the table, since
// its per-directive argument grammar is real logic, CAD-60 territory) and asserts every
// `case "X":` label is a known directive. A typo'd or renamed directive in that switch is
// caught here instead of silently extracting no scope (which would mis-flag a matcher as
// unused).
func TestDirectiveUsagesSwitchInCatalog(t *testing.T) {
	labels := funcNameSwitchStringLabels(t, "catalog.go", "directiveUsages")
	if len(labels) == 0 {
		t.Fatal("found no case labels in directiveUsages — the AST scan assumption broke")
	}
	for name := range labels {
		if !defaultDirectives[name] {
			t.Errorf("directiveUsages handles %q but it is not a known directive "+
				"(cadishfile.DefaultDirectives) — fix the case label or add the directive", name)
		}
	}
}

// TestKnownMatcherTypesDerivedFromCatalog documents that check's matcher-type set is the
// single-sourced catalog (used by isMatcherType to detect inline matcher scopes). It stays
// in lockstep with the pipeline matcher table via that catalog (pinned by
// pipeline.TestMatcherTableMatchesCatalog).
func TestKnownMatcherTypesDerivedFromCatalog(t *testing.T) {
	for _, s := range pipeline.MatcherSpecs() {
		if !knownMatcherTypes[s.Keyword] {
			t.Errorf("matcher keyword %q is in the pipeline table but not recognized by check.knownMatcherTypes "+
				"(cadishfile.DefaultMatcherTypes) — the catalogs drifted", s.Keyword)
		}
	}
	_ = cadishfile.DefaultMatcherTypes // anchor: both sets derive from this list
}

// funcNameSwitchStringLabels returns the string case labels from every switch statement
// inside the named top-level function of the given package source file.
func funcNameSwitchStringLabels(t *testing.T, path, fn string) map[string]bool {
	t.Helper()
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, path, nil, 0)
	if err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}
	out := map[string]bool{}
	for _, decl := range f.Decls {
		fd, ok := decl.(*ast.FuncDecl)
		if !ok || fd.Name.Name != fn {
			continue
		}
		ast.Inspect(fd, func(n ast.Node) bool {
			cc, ok := n.(*ast.CaseClause)
			if !ok {
				return true
			}
			for _, e := range cc.List {
				if lit, ok := e.(*ast.BasicLit); ok && lit.Kind == token.STRING {
					v := lit.Value
					if len(v) >= 2 && v[0] == '"' && v[len(v)-1] == '"' {
						out[v[1:len(v)-1]] = true
					}
				}
			}
			return true
		})
	}
	return out
}
