package pipeline

import (
	"go/ast"
	"go/parser"
	"go/token"
	"sort"
	"testing"

	"github.com/cadi-sh/cadish/internal/cadishfile"
)

// registry_guard_test.go is the ENFORCEMENT half of CAD-59. Its job is to make the
// shotgun-surgery omission class — "you added a matcher/directive name in one switch and
// forgot another" — a RED BUILD instead of a silent fall-through. Every guard here ties a
// hand-written switch (or a sibling catalog) back to the authoritative tables in
// registry.go, so the tables and the code that consumes them can never drift apart.

// setOf builds a string set.
func setOf(xs []string) map[string]bool {
	m := make(map[string]bool, len(xs))
	for _, x := range xs {
		m[x] = true
	}
	return m
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// assertSameSet fails with a precise, symmetric diff when two name sets differ.
func assertSameSet(t *testing.T, aName string, a map[string]bool, bName string, b map[string]bool) {
	t.Helper()
	for k := range a {
		if !b[k] {
			t.Errorf("%q is in %s but MISSING from %s — add it there (or remove it from %s)", k, aName, bName, aName)
		}
	}
	for k := range b {
		if !a[k] {
			t.Errorf("%q is in %s but MISSING from %s — add it there (or remove it from %s)", k, bName, aName, bName)
		}
	}
}

// TestMatcherTableMatchesCatalog asserts the matcher table's keyword set EQUALS the
// cadishfile matcher catalog (the parser-facing name list). Add a matcher keyword to one
// and forget the other → red build. This is the single-source anchor: DefaultMatcherTypes
// stays the low-layer name list (cadishfile can't import pipeline), and matcherSpecs
// carries the rich metadata; the two are pinned equal here.
func TestMatcherTableMatchesCatalog(t *testing.T) {
	tableKeywords := map[string]bool{}
	for _, s := range matcherSpecs {
		if tableKeywords[s.Keyword] {
			t.Errorf("duplicate matcher keyword %q in matcherSpecs", s.Keyword)
		}
		tableKeywords[s.Keyword] = true
	}
	assertSameSet(t, "matcherSpecs", tableKeywords, "cadishfile.DefaultMatcherTypes", setOf(cadishfile.DefaultMatcherTypes))
}

// TestDirectiveTableMatchesCatalog is the directive-seam twin: directiveSpecs' name set
// EQUALS cadishfile.DefaultDirectives. knownDirectives (compile.go) and check's directive
// sets all derive from DefaultDirectives, so pinning the table to it single-sources the
// name set across every consumer.
func TestDirectiveTableMatchesCatalog(t *testing.T) {
	tableNames := map[string]bool{}
	for _, s := range directiveSpecs {
		if tableNames[s.Name] {
			t.Errorf("duplicate directive name %q in directiveSpecs", s.Name)
		}
		tableNames[s.Name] = true
	}
	assertSameSet(t, "directiveSpecs", tableNames, "cadishfile.DefaultDirectives", setOf(cadishfile.DefaultDirectives))
}

// TestEveryMatcherKindInTable proves the table covers every matcherKind the code declares,
// and that the two kind-name maps derived from it are exhaustive. A new `kindXxx` constant
// with no matcherSpecs row would make matcherKindKeyword emit the "unknown" sentinel (and
// matcherType never resolve it) — here it fails loudly instead.
func TestEveryMatcherKindInTable(t *testing.T) {
	declared := matcherKindConstNames(t) // e.g. {"kindPath", "kindAll", …}
	if len(declared) != len(matcherSpecs) {
		t.Errorf("matcher kind count mismatch: %d matcherKind constants declared, %d matcherSpecs rows — "+
			"every kind needs exactly one table row (and vice versa)", len(declared), len(matcherSpecs))
	}
	// Every declared kind must resolve to a non-"unknown" keyword via the table-backed map.
	for name, val := range declared {
		if got := matcherKindKeyword(val); got == "unknown" {
			t.Errorf("matcher kind %s has no matcherSpecs row — matcherKindKeyword falls through to the "+
				"\"unknown\" sentinel, silently mis-projecting it at the edge. Add a row to matcherSpecs.", name)
		}
	}
}

// TestCompileMatcherCoversEveryInlineKind is the build-switch guard: every INLINE matcher
// kind (matcherType-resolvable, so it flows into compileMatcher) MUST have a `case` in
// compileMatcher's switch. compileMatcher has NO default arm, so a missing case is a SILENT
// bug — it would return a zero-populated matcher that never matches. The two definition-only
// kinds (classify, all) are compiled by Compile's deferred resolver passes, never by
// compileMatcher, so they are the documented exceptions.
func TestCompileMatcherCoversEveryInlineKind(t *testing.T) {
	built := compileMatcherCaseKinds(t) // kind idents that have a build case
	deferredKinds := map[string]bool{"kindClassify": true, "kindAll": true}

	// Map matcherSpecs rows to their kind constant NAME so we can compare to the source scan.
	kindNameByVal := map[matcherKind]string{}
	for name, val := range matcherKindConstNames(t) {
		kindNameByVal[val] = name
	}
	for _, s := range matcherSpecs {
		name := kindNameByVal[s.kind]
		switch {
		case s.Inline && !built[name]:
			t.Errorf("inline matcher %q (kind %s) has NO case in compileMatcher — it would fall through to a "+
				"zero matcher (silent non-match). Add a `case %s:` arm, or mark the spec Inline:false if it is a "+
				"definition-only form.", s.Keyword, name, name)
		case !s.Inline && built[name] && !deferredKinds[name]:
			t.Errorf("matcher %q (kind %s) is marked Inline:false but HAS a compileMatcher case — either make it "+
				"Inline:true or remove the dead case.", s.Keyword, name)
		}
	}
	// Keep the deferred allow-list honest: neither classify nor all may sneak a build case.
	for name := range deferredKinds {
		if built[name] {
			t.Errorf("%s is a definition-only kind but has a compileMatcher case — it must be compiled via "+
				"Compile's deferred resolver passes, not compileMatcher", name)
		}
	}
}

// TestCompileDirectiveSwitchInTable scans every directive-name switch inside Compile
// (Pass 1's `switch v.Name` and Pass 2's `switch d.Name`) and asserts every string case
// label is a directive in the authoritative table. Add a `case "newthing":` to compile.go
// but forget the catalog → red build (the label is not a known directive).
func TestCompileDirectiveSwitchInTable(t *testing.T) {
	labels := compileDirectiveCaseLabels(t)
	if len(labels) == 0 {
		t.Fatal("found no directive-name case labels in Compile — the AST scan assumption broke")
	}
	for _, name := range sortedKeys(labels) {
		if _, ok := directiveSpecByName[name]; !ok {
			t.Errorf("compile.go handles directive %q in a `switch …Name` case, but it is NOT in the "+
				"directiveSpecs table (nor cadishfile.DefaultDirectives) — add it to the catalog + table.", name)
		}
	}
}

// TestDirectiveGlobalDerivedFromCatalog asserts the table's Global() is genuinely derived
// from the single-sourced cadishfile.GlobalBlockDirectives allowlist (not a hand-kept
// copy), so the "global-only" classification cannot drift from the set the config layer +
// compile.go's placement guard consume.
func TestDirectiveGlobalDerivedFromCatalog(t *testing.T) {
	for _, s := range directiveSpecs {
		if s.Global() != cadishfile.IsGlobalBlockDirective(s.Name) {
			t.Errorf("DirectiveSpec(%q).Global()=%v but cadishfile.IsGlobalBlockDirective=%v — the derivation broke",
				s.Name, s.Global(), cadishfile.IsGlobalBlockDirective(s.Name))
		}
	}
}

// ---------------------------------------------------------------------------
// AST source-scan helpers (same technique as check/registry_guard_test.go and the
// conformance coverage gate: read the real source so a guard can't drift from a copy).
// ---------------------------------------------------------------------------

func parseSourceFile(t *testing.T, path string) *ast.File {
	t.Helper()
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, path, nil, 0)
	if err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}
	return f
}

// matcherKindConstNames returns the matcherKind constant names declared in matcher.go
// mapped to their iota VALUE (kindPath=0, …). It finds the `const (…)` block whose first
// spec is typed `matcherKind` and assigns sequential values to every name in it.
func matcherKindConstNames(t *testing.T) map[string]matcherKind {
	t.Helper()
	f := parseSourceFile(t, "matcher.go")
	out := map[string]matcherKind{}
	for _, decl := range f.Decls {
		gd, ok := decl.(*ast.GenDecl)
		if !ok || gd.Tok != token.CONST {
			continue
		}
		typed := false
		for _, spec := range gd.Specs {
			vs, ok := spec.(*ast.ValueSpec)
			if !ok {
				continue
			}
			if id, ok := vs.Type.(*ast.Ident); ok && id.Name == "matcherKind" {
				typed = true
			}
		}
		if !typed {
			continue
		}
		var i matcherKind
		for _, spec := range gd.Specs {
			vs, ok := spec.(*ast.ValueSpec)
			if !ok {
				continue
			}
			for _, name := range vs.Names {
				out[name.Name] = i
				i++
			}
		}
	}
	if len(out) == 0 {
		t.Fatal("found no matcherKind constants in matcher.go — the AST scan assumption broke")
	}
	return out
}

// compileMatcherCaseKinds returns the set of `kindXxx` identifiers that appear as case
// labels in compileMatcher's `switch kind` in matcher.go.
func compileMatcherCaseKinds(t *testing.T) map[string]bool {
	t.Helper()
	f := parseSourceFile(t, "matcher.go")
	out := map[string]bool{}
	for _, decl := range f.Decls {
		fd, ok := decl.(*ast.FuncDecl)
		if !ok || fd.Name.Name != "compileMatcher" {
			continue
		}
		ast.Inspect(fd, func(n ast.Node) bool {
			cc, ok := n.(*ast.CaseClause)
			if !ok {
				return true
			}
			for _, e := range cc.List {
				if id, ok := e.(*ast.Ident); ok && len(id.Name) > 4 && id.Name[:4] == "kind" {
					out[id.Name] = true
				}
			}
			return true
		})
	}
	if len(out) == 0 {
		t.Fatal("found no kind case labels in compileMatcher — the AST scan assumption broke")
	}
	return out
}

// compileDirectiveCaseLabels returns the set of string case labels from every
// directive-name switch inside Compile — a SwitchStmt whose Tag is a selector ending in
// `.Name` (i.e. `v.Name` / `d.Name`). Bounding to `.Name` switches excludes the unrelated
// argument switches (geo granularity, redirect codes, cache_ttl sub-keywords) that switch
// on other expressions, so only genuine directive keywords are collected.
func compileDirectiveCaseLabels(t *testing.T) map[string]bool {
	t.Helper()
	f := parseSourceFile(t, "compile.go")
	out := map[string]bool{}
	for _, decl := range f.Decls {
		fd, ok := decl.(*ast.FuncDecl)
		if !ok || fd.Name.Name != "Compile" {
			continue
		}
		ast.Inspect(fd, func(n ast.Node) bool {
			sw, ok := n.(*ast.SwitchStmt)
			if !ok {
				return true
			}
			sel, ok := sw.Tag.(*ast.SelectorExpr)
			if !ok || sel.Sel.Name != "Name" {
				return true
			}
			for _, stmt := range sw.Body.List {
				cc, ok := stmt.(*ast.CaseClause)
				if !ok {
					continue
				}
				for _, e := range cc.List {
					if lit, ok := e.(*ast.BasicLit); ok && lit.Kind == token.STRING {
						out[unquote(lit.Value)] = true
					}
				}
			}
			return true
		})
	}
	return out
}

// unquote strips the surrounding double quotes from a Go string literal token.
func unquote(s string) string {
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		return s[1 : len(s)-1]
	}
	return s
}

// ---------------------------------------------------------------------------
// Setup-directive lowering guard (CAD-60)
// ---------------------------------------------------------------------------

// TestEverySetupDirectiveHasLowering is the CAD-60 enforcement: every DirectiveSetup row
// in the authoritative directive table MUST name its lowering owner in
// setupLoweringByName. This makes the arch-review §5 R1 omission class — a new setup
// directive whose meaning is silently re-derived in a hand-mirror (the way
// config.validateOriginStructure hand-copied buildOrigins) — a RED BUILD: you cannot add
// a setup directive without recording, in one authoritative place, who lowers it.
func TestEverySetupDirectiveHasLowering(t *testing.T) {
	for _, s := range directiveSpecs {
		if s.Phase != DirectiveSetup {
			continue
		}
		l, ok := setupLoweringByName[s.Name]
		if !ok {
			t.Errorf("setup directive %q has no lowering owner in setupLoweringByName — "+
				"record who lowers it (a config builder, pipeline.Compile, a pool-inner "+
				"knob, or import splice); do NOT re-derive its meaning in a new hand-mirror",
				s.Name)
			continue
		}
		if !knownSetupLowerings[l] {
			t.Errorf("setup directive %q maps to unknown SetupLowering %q", s.Name, l)
		}
	}
}

// TestSetupLoweringHasNoStaleEntries is the reverse guard: every key in
// setupLoweringByName MUST be a real DirectiveSetup directive. A leftover entry for a
// renamed/removed directive (or one whose phase changed away from setup) is a lie the map
// tells about the grammar — fail it so the table tracks the directive set exactly.
func TestSetupLoweringHasNoStaleEntries(t *testing.T) {
	setupNames := map[string]bool{}
	for _, s := range directiveSpecs {
		if s.Phase == DirectiveSetup {
			setupNames[s.Name] = true
		}
	}
	for name := range setupLoweringByName {
		if !setupNames[name] {
			t.Errorf("setupLoweringByName has entry %q which is not a DirectiveSetup "+
				"directive (renamed, removed, or its phase changed?)", name)
		}
	}
}

// TestSetupLoweringValuesKnown asserts every tag used in the map is in the closed
// knownSetupLowerings set, so a typo'd tag literal can't slip past the first guard.
func TestSetupLoweringValuesKnown(t *testing.T) {
	for name, l := range setupLoweringByName {
		if !knownSetupLowerings[l] {
			t.Errorf("directive %q uses unknown SetupLowering tag %q", name, l)
		}
	}
}
