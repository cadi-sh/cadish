package check

import (
	"errors"
	"net"
	"net/netip"
	"path/filepath"
	"strings"

	"github.com/cadi-sh/cadish/internal/cadishfile"
	"github.com/cadi-sh/cadish/internal/config"
	"github.com/cadi-sh/cadish/internal/pipeline"
)

// Check loads the Cadishfile at path, resolves its imports, and analyzes it into
// a complexity Report. A parse or read error on the *root* file is returned as
// err (a *cadishfile.ParseError or os error) so the caller can print a
// "file:line:col" diagnostic; all other findings — including import failures and
// per-site warnings — live in the returned Report.
func Check(path string) (*Report, error) {
	f, err := cadishfile.ParseFile(path)
	if err != nil {
		return nil, err
	}
	rep := analyzeFile(path, f, false)
	// Structural build validation (the `cadish run` config-build path, side-effect
	// free): catches errors the lint/AST pass cannot — a site with no `upstream`,
	// a duplicate upstream, an `origin chain` referencing an undeclared upstream, a
	// malformed `sticky` line — so `check` is a true pre-flight gate.
	addStructuralDiag(rep, config.ValidateStructureFile(path))
	rep.dedupe()
	return rep, nil
}

// CheckSource analyzes already-parsed source. filename is used for positions and
// for resolving imports relative to its directory. It is the in-memory analogue
// of Check, used in tests.
func CheckSource(filename string, src []byte) (*Report, error) {
	f, err := cadishfile.Parse(filename, src)
	if err != nil {
		return nil, err
	}
	rep := analyzeFile(filename, f, false)
	addStructuralDiag(rep, config.ValidateStructure(filename, string(src), filepath.Dir(filename)))
	rep.dedupe()
	return rep, nil
}

// CheckSourceSandboxed is the sandboxed variant of CheckSource for use in the
// admin playground (/api/validate). It performs NO filesystem access: import
// directives are blocked (a clear diagnostic is emitted instead of reading the
// file) and geo/maxmind path probes are skipped. All non-filesystem diagnostics
// (unknown directives, arity errors, matcher issues, etc.) are still produced.
//
// This prevents the admin endpoint from becoming an arbitrary host-file read
// primitive when an attacker submits a config containing `import /etc/passwd`
// or `geo { source maxmind /run/secrets/... }`.
func CheckSourceSandboxed(filename string, src []byte) (*Report, error) {
	f, err := cadishfile.Parse(filename, src)
	if err != nil {
		return nil, err
	}
	rep := analyzeFile(filename, f, true)
	// Sandboxed structural validation: no filesystem access (imports splice to
	// nothing), so the playground gets the same no-upstream/dup-upstream/chain/
	// sticky structural verdict without becoming a host-file read primitive.
	addStructuralDiag(rep, config.ValidateStructureSandboxed(filename, string(src)))
	rep.dedupe()
	return rep, nil
}

// addStructuralDiag records a config-build error (from config.ValidateStructure*)
// as a SevError "build-error" diagnostic on the report, carrying the real
// file:line:col so `check` output matches what `run` would print. A nil err is a
// no-op. The position is recovered structurally from the typed error
// (*pipeline.CompileError / *cadishfile.ParseError); any other error is recorded
// with its full message (which already reads "file:line:col: msg").
func addStructuralDiag(rep *Report, err error) {
	if err == nil {
		return
	}
	// An import failure (a cycle, or a glob that matched no files) is already reported
	// as a clean diagnostic by the check resolver (load.go): `import-cycle` for a
	// cycle, `missing-import` for an unresolved/zero-match import. The structural
	// pre-flight (config.ValidateStructure) re-discovers the SAME failure through
	// pipeline.SpliceImports; surfacing it again as a `build-error` would double-count
	// one problem (and historically leaked an internal "call SpliceImports before
	// Compile" message). Suppress the duplicate.
	if isImportCycleErr(err) && hasDiagCode(rep, "import-cycle") {
		return
	}
	if isImportResolveErr(err) && hasDiagCode(rep, "missing-import") {
		return
	}
	var ce *pipeline.CompileError
	if errors.As(err, &ce) {
		rep.Diagnostics = append(rep.Diagnostics, newDiag(SevError, ce.Pos, "build-error", "%s", ce.Msg))
		return
	}
	var pe *cadishfile.ParseError
	if errors.As(err, &pe) {
		pos := cadishfile.Pos{File: pe.File, Line: pe.Line, Col: pe.Col}
		rep.Diagnostics = append(rep.Diagnostics, newDiag(SevError, pos, "build-error", "%s", pe.Msg))
		return
	}
	rep.Diagnostics = append(rep.Diagnostics, newDiag(SevError, cadishfile.Pos{}, "build-error", "%v", err))
}

// isImportCycleErr reports whether err describes an import cycle (the structural
// pre-flight surfaces it through the splice path as a wrapped CompileError).
func isImportCycleErr(err error) bool {
	return err != nil && strings.Contains(err.Error(), "import cycle")
}

// isImportResolveErr reports whether err is an import-resolution failure surfaced
// by the structural pre-flight (pipeline.SpliceImports wraps it as "import <path>:
// <reason>"). The check resolver already reports the same failure as a positioned
// `missing-import`, so the build-error copy is a duplicate of one problem.
func isImportResolveErr(err error) bool {
	if err == nil {
		return false
	}
	var ce *pipeline.CompileError
	if errors.As(err, &ce) {
		return strings.HasPrefix(ce.Msg, "import ")
	}
	return false
}

// hasDiagCode reports whether the report already carries a diagnostic with code.
func hasDiagCode(rep *Report, code string) bool {
	for _, d := range rep.Diagnostics {
		if d.Code == code {
			return true
		}
	}
	for _, s := range rep.Sites {
		for _, d := range s.Diagnostics {
			if d.Code == code {
				return true
			}
		}
	}
	return false
}

// detectDuplicateSites flags two site blocks that declare the SAME address. The
// runtime selects a site by first-match (server.selectSite: exact host index, then
// "*." suffix), so a second site with an address already claimed by an earlier site
// is UNREACHABLE — every request for that host serves from the first block, and the
// later block's directives (a different upstream, cache policy, tls) silently never
// run. sites=2 but the operator gets one site's behavior with no signal. It is a
// file-level WARNING positioned at the shadowed (later) block. Address comparison is
// host-normalized (lower-cased, :port stripped) to match how the server indexes.
func detectDuplicateSites(sites []*cadishfile.Site, rep *Report) {
	seen := map[string]cadishfile.Pos{} // normalized address -> first site's position
	for _, s := range sites {
		for _, addr := range s.Addresses {
			key := normalizeSiteAddr(addr)
			if key == "" {
				continue
			}
			if first, dup := seen[key]; dup {
				rep.Diagnostics = append(rep.Diagnostics, newDiag(SevWarning, s.Pos, "duplicate-site",
					"duplicate site address %q (first declared at %s); the runtime selects a site by first match, so this later block is unreachable — its upstream/cache/tls never run. Merge the blocks or give this one a distinct address",
					addr, first))
				continue
			}
			seen[key] = s.Pos
		}
	}
}

// normalizeSiteAddr lower-cases a site address token and strips any :port, matching
// how the server's routing indexes hosts (server.normalizeAddr). A bare "" stays "".
func normalizeSiteAddr(addr string) string {
	addr = strings.ToLower(strings.TrimSpace(addr))
	if addr == "" {
		return ""
	}
	if h, _, err := net.SplitHostPort(addr); err == nil {
		return h
	}
	return addr
}

// detectNoOpTopLevelBody warns when a file has site blocks AND ALSO statements OUTSIDE
// any site (in f.Body). config.Load splices imports and builds pipelines PER SITE — it
// never runs a top-level (outside-a-site) statement — so each one is a RUNTIME NO-OP. The
// most dangerous source is a site-address list that dropped an address into the top-level
// body (the production-525 silent-drop class): a forgotten comma in
// `intranet`\n`api.internal {` leaves `intranet` as a no-op top-level directive, so the
// TLS cert / serving covers one fewer host with NO signal. The dotted/`:port`/`scheme://`
// first-address shapes are caught as a hard parse error (cadishfile.unseparatedAddrWrap),
// but a bare single-label first address is shape-indistinguishable from a directive name —
// the parser cannot reject it without false positives (it would break Format round-trip) —
// so this warning is where the single-label residual (R12) is surfaced. A bare importable
// fragment (NO sites) legitimately carries top-level statements (analyzed as "(top-level)"
// below), so it is NOT flagged.
func detectNoOpTopLevelBody(f *cadishfile.File, rep *Report) {
	if len(f.Sites) == 0 {
		return
	}
	for _, n := range f.Body {
		switch d := n.(type) {
		case *cadishfile.Directive:
			// A top-level `import` is a DOCUMENTED no-op that both run (config.Load splices
			// imports per-site only, never the root body's) and check IGNORE — see
			// docs/cadishfile-reference.md. Flagging it (and offering the "comma-separate
			// every address" remedy, which is nonsense for an import) contradicts that
			// contract, so skip it. The R12 single-label-address residual this warning exists
			// for is unaffected.
			if d.Name == "import" {
				continue
			}
			rep.Diagnostics = append(rep.Diagnostics, newDiag(SevWarning, d.Pos, "noop-top-level-statement",
				"%q is a top-level statement OUTSIDE any site block; with site blocks present cadish runs directives only INSIDE a site, so this never takes effect. If it is a wrapped site address that lost its comma (e.g. `intranet` then `api.internal {`), comma-separate every address; otherwise move it into the relevant site { } block or remove it",
				d.Name))
		case *cadishfile.MatcherDef:
			rep.Diagnostics = append(rep.Diagnostics, newDiag(SevWarning, d.Pos, "noop-top-level-statement",
				"matcher @%s is defined at top level OUTSIDE any site block and never takes effect (matchers are per-site); move it into the site that uses it",
				d.Name))
		}
	}
}

// analyzeFile resolves imports then analyzes every site (or the top-level body).
// sandbox disables all filesystem access: imports produce a diagnostic instead of
// reading from disk, and geo/maxmind path probes are skipped.
func analyzeFile(path string, f *cadishfile.File, sandbox bool) *Report {
	rep := &Report{Path: path}
	r := &resolver{diags: &rep.Diagnostics, sandbox: sandbox}
	baseDir := filepath.Dir(path)
	abs, err := filepath.Abs(path)
	if err != nil {
		abs = path
	}
	stack := []string{abs}

	// Resolve imports the way `cadish run` (config.Load) does, so check and run
	// agree. config.Load splices imports PER SITE only — it never resolves the
	// ROOT file's top-level body imports; a top-level `import …` (outside any site)
	// is a run-time no-op. So when the file has sites, do NOT resolve f.Body's
	// imports — otherwise a top-level `import self` would be flagged as a cycle here
	// while run starts fine (F2). When there are NO sites, the file is a bare
	// importable fragment analyzed as "(top-level)"; resolving its imports is a
	// lint convenience (not a runnable config), so keep that path.
	if len(f.Sites) == 0 {
		f.Body = r.resolveNodes(f.Body, baseDir, stack)
	}
	for _, s := range f.Sites {
		s.Body = r.resolveNodes(s.Body, baseDir, stack)
	}

	// Expand `group { … }` site-groups into per-tenant sites so the report
	// reflects what actually serves. A malformed group is left as-is here (config
	// load surfaces the real error); `tenant` is a recognized directive either way.
	if expanded, err := cadishfile.ExpandGroups(f.Sites); err == nil {
		f.Sites = expanded
	}

	detectDuplicateSites(f.Sites, rep)
	detectNoOpTopLevelBody(f, rep)
	detectUnconsumedGlobalDirectives(f, rep)

	// Precompute the cross-site trust_proxy union ONCE: the cluster peer-listener trust
	// check asks whether ANY site trusts the peer network (the peer listener is process-
	// global, and a peer-forwarded request may route to any site). Scan every site body,
	// or the top-level body when the file is a bare fragment with no sites.
	trustBodies := make([][]cadishfile.Node, 0, len(f.Sites)+1)
	for _, s := range f.Sites {
		trustBodies = append(trustBodies, s.Body)
	}
	if len(f.Sites) == 0 {
		trustBodies = append(trustBodies, f.Body)
	}
	trustAll := collectTrustProxies(trustBodies)

	for _, s := range f.Sites {
		sr := analyzeSite(s.Addresses, s.Pos, s.Body, baseDir, sandbox, trustAll)
		compileSite(s, sr)
		rep.Sites = append(rep.Sites, sr)
	}
	if len(f.Sites) == 0 && len(f.Body) > 0 {
		sr := analyzeSite([]string{"(top-level)"}, cadishfile.Pos{File: path}, f.Body, baseDir, sandbox, trustAll)
		compileSite(&cadishfile.Site{Addresses: []string{"(top-level)"}, Body: f.Body, Pos: cadishfile.Pos{File: path}}, sr)
		rep.Sites = append(rep.Sites, sr)
	}
	validateValues(f, rep, baseDir, sandbox)
	return rep
}

// compileSite compiles a site into its runtime pipeline (pipeline.Compile) and,
// on failure, records the *pipeline.CompileError as a SevError "compile-error"
// diagnostic on the site report — carrying the real file:line:col so `check`
// output matches what `run` would print. This makes `cadish check` a true
// pre-flight gate: a config that lints clean at the AST level but cannot compile
// (e.g. `undefined matcher @x`, `classify value must be non-empty`) now fails
// check with a non-zero exit, instead of passing check and refusing to boot at
// `cadish run`.
//
// Compile is PURE — it builds only the in-memory pipeline (no filesystem, no
// network, no mmdb load) — so it runs in the sandboxed (admin playground) path too.
// A non-CompileError (should not happen) is still surfaced, positioned at the site.
func compileSite(s *cadishfile.Site, sr *SiteReport) {
	if _, err := pipeline.Compile(s); err != nil {
		var ce *pipeline.CompileError
		if errors.As(err, &ce) {
			sr.add(SevError, ce.Pos, "compile-error", "%s", ce.Msg)
			return
		}
		sr.add(SevError, s.Pos, "compile-error", "%v", err)
	}
}

// validateValues runs the value-level validators that `config.Load` uses (sizes,
// listen/bind addresses) directly against the AST, recording failures as positioned
// error diagnostics. This catches a bogus `cache { ram 256MiBi }` or `admin { listen
// 0.0.0.0.1:9090 }` at LINT time with a file:line, instead of leaving size errors to
// startup and address errors to net.Listen bind. It reuses config's exported validators
// (the single source of truth) rather than building the runtime, so it does no I/O and
// never trips structural requirements (e.g. "site has no upstream") that are irrelevant
// to a lint.
// sandbox disables geo/maxmind file probes (used by the admin playground).
func validateValues(f *cadishfile.File, rep *Report, baseDir string, sandbox bool) {
	scan := func(nodes []cadishfile.Node) {
		for _, n := range nodes {
			d, ok := n.(*cadishfile.Directive)
			if !ok {
				continue
			}
			// Non-block, value-bearing directives.
			if d.Name == "cache_ttl" {
				validateCacheTTL(d, rep)
				validateDeadStatusRule(d, rep)
			}
			if d.Name == "storage" {
				validateDeadStatusRule(d, rep)
			}
			if !d.HasBlock {
				continue
			}
			// Dispatch block validators through the registry (directiveValidators,
			// registry.go) rather than a hand-written switch, so a validateXxxBlock
			// added without wiring is caught by the meta-guard
			// (TestEveryBlockValidatorRegistered).
			if v := directiveValidators[d.Name]; v != nil {
				v(d, rep, baseDir, sandbox)
			}
		}
	}
	if f.Global != nil {
		scan(f.Global.Body)
	}
	scan(f.Body)
	// zero-disk-tier pairs a scope's disk BUDGET with its disk ROUTES — runtime-store
	// semantics that only exist where the runtime builds a store: a SITE body (config
	// buildStore is per-site). A global `cache { tier … -> disk }` or a stray top-level
	// `storage … -> disk` never builds a store (the top-level copy is already flagged
	// noop-top-level-statement), so running the pairing there would attach runtime
	// advice to inert config. Hence the check runs on site bodies ONLY, not inside
	// scan. (The zero-ram-tier warning in validateCacheBlock still runs on every scope
	// — it flags the `ram 0` literal itself, a known pre-existing asymmetry.)
	//
	// In the sandboxed (playground) path imports splice to NOTHING (load.go emits
	// import-not-allowed instead of reading the fragment), so an imported `cache`
	// block's disk budget is invisible here and the pairing would fire spuriously.
	// The import-not-allowed diagnostic already tells the user the analysis is
	// partial, so suppress the advisory for the whole submission; per-scope import
	// tracking is not possible at this point — resolution already removed the nodes.
	zeroDiskApplies := !sandbox || !hasDiagCode(rep, "import-not-allowed")
	for _, s := range f.Sites {
		scan(s.Body)
		if zeroDiskApplies {
			validateZeroDiskRouting(s.Body, rep)
		}
	}
	tlsConfigWarnings(f, rep)
	tlsDNSProviderWarnings(f, rep)
	acmeHostIssuabilityWarnings(f, rep)
	if !sandbox {
		fileExistenceWarnings(f, rep, baseDir)
		tlsCertCoverageWarnings(f, rep, baseDir)
		tlsKeypairWarnings(f, rep, baseDir)
	}
}

// analyzeSite is the heart of the report: it builds the matcher/directive model
// for one site and computes its metrics, diagnostics and suggestions.
// sandbox disables geo/maxmind filesystem probes (used by the admin playground).
func analyzeSite(addrs []string, pos cadishfile.Pos, body []cadishfile.Node, baseDir string, sandbox bool, trustAll []netip.Prefix) *SiteReport {
	sr := &SiteReport{
		Addresses:   addrs,
		Position:    pos.String(),
		PhaseCounts: map[Phase]int{},
	}

	// Pass 1: collect matcher definitions; flag duplicates and unknown types.
	defs := map[string]*cadishfile.MatcherDef{}
	for _, n := range body {
		m, ok := n.(*cadishfile.MatcherDef)
		if !ok {
			continue
		}
		sr.MatcherCount++
		if prev, dup := defs[m.Name]; dup {
			sr.add(SevWarning, m.Pos, "duplicate-matcher",
				"duplicate matcher @%s (first defined at %s); the later definition shadows it", m.Name, prev.Pos)
		} else {
			defs[m.Name] = m
		}
		if !isMatcherType(m.Type) {
			sr.add(SevWarning, m.Pos, "unknown-matcher-type",
				"unknown matcher type %q for @%s", m.Type, m.Name)
		}
	}

	// Pass 2: walk directives — phase counts, unknown names, arity, and the set
	// of matchers a request actually evaluates.
	referenced := map[string]bool{}

	// An `all` (AND-composite) matcher references other named matchers in its OWN args
	// (`@name all @a !@b`). Mark those sub-matchers used so they are not flagged dead, and
	// flag an undefined sub-ref. (The composite itself is counted/flagged via the normal
	// directive scan below.)
	for _, m := range defs {
		if m.Type != "all" {
			continue
		}
		for _, a := range m.Args {
			isRef := a.Kind == cadishfile.ArgMatcherRef || strings.HasPrefix(a.Raw, "!@")
			if !isRef {
				continue
			}
			name := strings.TrimPrefix(strings.TrimPrefix(a.Raw, "!"), "@")
			if name == "" {
				continue
			}
			referenced[name] = true
			if _, ok := defs[name]; !ok {
				sr.add(SevWarning, a.Pos, "undefined-matcher",
					"all matcher @%s references undefined matcher @%s", m.Name, name)
			}
		}
	}
	var cost CostBreakdown
	regexEvals := 0
	for _, n := range body {
		d, ok := n.(*cadishfile.Directive)
		if !ok {
			continue
		}
		sr.DirectiveCount++
		sr.PhaseCounts[phaseOfDirective(d)]++
		if !defaultDirectives[d.Name] {
			sr.add(SevWarning, d.Pos, "unknown-directive", "unknown directive %q", d.Name)
		}
		checkArity(d, sr)
		checkEmptyBraces(d, sr)

		// A `classify { … }` block is setup-shaped but DOES reference matchers in
		// its `when` rows: mark them used (so they are not flagged dead) and count
		// each once toward per-request cost (the derived token is resolved once per
		// request, evaluating its rows' matchers first-match-wins).
		if d.Name == "classify" {
			for _, ref := range classifyMatcherRefs(d) {
				referenced[ref.name] = true
				if _, ok := defs[ref.name]; !ok {
					sr.add(SevWarning, ref.pos, "undefined-matcher",
						"classify {%s} references undefined matcher @%s", classifyTokenOf(d), ref.name)
				}
			}
			continue
		}

		// Setup directives are parse-once: they do not contribute to per-request
		// cost, and their args are not matcher scopes.
		if phaseOf(d.Name) == PhaseSetup {
			continue
		}

		u := directiveUsages(d)
		for _, ref := range u.refs {
			referenced[ref.name] = true
			if _, ok := defs[ref.name]; !ok {
				sr.add(SevWarning, ref.pos, "undefined-matcher",
					"directive %s references undefined matcher @%s", d.Name, ref.name)
			}
		}
		for _, in := range u.inlines {
			if !isMatcherType(in.typ) {
				continue
			}
			cl, isRe := classifyMatcher(in.typ, in.args)
			cost.addClass(cl)
			if isRe {
				regexEvals++
			}
		}
		for _, sel := range u.selectors {
			if sel == "status" {
				cost.Exact++ // a cheap status compare
			}
		}
	}

	// Each referenced named matcher is evaluated once per request (results are
	// cached for the request — see pipeline MATCH phase), so count it once.
	for name := range referenced {
		m := defs[name]
		if m == nil {
			continue
		}
		cl, isRe := classifyMatcher(m.Type, m.Args)
		cost.addClass(cl)
		if isRe {
			regexEvals++
		}
	}

	sr.RegexEvalsPerRequest = regexEvals
	sr.CostBreakdown = cost
	sr.EstimatedCost = cost.Cost()

	// Unreferenced matcher definitions are dead — but only warn when the scope is
	// a real config (has directives); a bare imported fragment legitimately
	// defines matchers for its importer to use.
	if sr.DirectiveCount > 0 {
		for _, n := range body {
			if m, ok := n.(*cadishfile.MatcherDef); ok && !referenced[m.Name] && defs[m.Name] == m {
				sr.add(SevWarning, m.Pos, "unused-matcher",
					"matcher @%s is defined but never referenced", m.Name)
			}
		}
	}

	// Run every registered site-level detector. The registry (siteRules, registry.go)
	// replaces the old hand-written call list: a detector that is written but not
	// registered is caught by the meta-guard (TestEverySiteDetectorRegistered) instead
	// of silently never running. Registry order == the original call order, so the
	// diagnostic sequence is unchanged.
	rc := siteRuleCtx{body: body, defs: defs, sr: sr, baseDir: baseDir, sandbox: sandbox, trustProxyAll: trustAll}
	for _, rule := range siteRules {
		rule.run(rc)
	}
	sr.Suggestions = suggest(body, defs)

	return sr
}

// add appends a diagnostic to the site report.
func (sr *SiteReport) add(sev Severity, pos cadishfile.Pos, code, format string, args ...any) {
	sr.Diagnostics = append(sr.Diagnostics, newDiag(sev, pos, code, format, args...))
}

// checkEmptyBraces warns when a directive argument is an empty "{}" placeholder.
// The lexer keeps a brace-balanced run with no interior whitespace as a single
// word token, so writing `cache_key {}` (where a value or a real placeholder like
// `{device}` was intended) is silently accepted as a literal "{}" token rather
// than opening a block. That is almost never what the author meant, so flag it.
func checkEmptyBraces(d *cadishfile.Directive, sr *SiteReport) {
	for _, a := range d.Args {
		if !a.Quoted && a.Raw == "{}" {
			sr.add(SevWarning, a.Pos, "empty-braces",
				"directive %s has an empty `{}` argument; it is treated as a literal token, not a block or placeholder — remove it or fill in the intended value", d.Name)
		}
	}
}

// checkArity performs light, non-strict arity sanity for known directives. The
// parser is the source of truth for syntax; these only catch obviously-incomplete
// directives.
func checkArity(d *cadishfile.Directive, sr *SiteReport) {
	switch d.Name {
	case "cache_key":
		if len(d.Args) == 0 {
			// A `cache_key` with NO tokens silently falls back to the built-in default
			// key (method host path) — almost always a typo (a dropped token list or a
			// line wrapped wrong), so the operator gets the default key with no signal.
			sr.add(SevWarning, d.Pos, "cache-key-empty",
				"cache_key has no tokens; it silently falls back to the default key `method host path` — likely a typo. Add the tokens you meant (e.g. `cache_key host path`) or remove the line to use the default explicitly")
		}
	case "respond":
		if len(d.Args) >= 1 && d.Args[0].Raw == "on_error" {
			// `respond on_error [@scope] STATUS BODY` (D57): origin-error fallback page.
			if len(d.Args) < 3 {
				sr.add(SevWarning, d.Pos, "arity", "respond on_error needs STATUS and BODY (e.g. `respond on_error 503 \"maintenance\"`)")
			}
		} else if len(d.Args) < 2 {
			sr.add(SevWarning, d.Pos, "arity", "respond needs at least PATH and CODE (e.g. `respond /health 200 \"OK\"`)")
		}
	case "redirect":
		// Three forms: `PATH_REGEX CODE TARGET` / `@scope CODE TARGET` (both ≥3 args)
		// or `CODE map { … }` (block). The scoped form is disambiguated by a leading
		// @matcher but still needs at least scope+code+target.
		isMap := (len(d.Args) >= 2 && d.Args[1].Raw == "map") || d.HasBlock
		if !isMap && len(d.Args) < 3 {
			sr.add(SevWarning, d.Pos, "arity", "redirect needs `PATH_REGEX CODE TARGET` (e.g. `redirect ^/es(/.*)?$ 301 https://{host}/espanol$1`), `@scope CODE TARGET`, or `CODE map { … }`")
		}
	case "route":
		if !hasArg(d.Args, "->") {
			sr.add(SevWarning, d.Pos, "arity", "route needs `@matcher -> UPSTREAM`")
		}
	case "storage":
		if !hasArg(d.Args, "->") {
			sr.add(SevWarning, d.Pos, "arity", "storage needs `<selector> -> ram|disk`")
		}
	case "cache_ttl":
		if !hasArg(d.Args, "ttl") && !hasArg(d.Args, "hit_for_miss") && !hasArg(d.Args, "from_header") {
			sr.add(SevWarning, d.Pos, "arity", "cache_ttl needs a `ttl DUR`, `from_header HEADER`, or `hit_for_miss DUR` action")
		}
	case "cors":
		if len(d.Args) == 0 {
			sr.add(SevWarning, d.Pos, "arity", "cors needs `*` or an origin list")
		}
	case "transform":
		sr.add(SevWarning, d.Pos, "no-op-directive",
			"`transform { … }` is a no-op: use the `replace` directive directly (e.g. `replace OLD NEW`)")
	}
}

// pathGlobsOf returns the path globs a selection directive is scoped on, drawn
// from both named path matchers it references and inline path matchers. It is
// used for conservative subset-shadowing detection.
func pathGlobsOf(d *cadishfile.Directive, defs map[string]*cadishfile.MatcherDef) []string {
	var globs []string
	u := directiveUsages(d)
	for _, ref := range u.refs {
		if m := defs[ref.name]; m != nil && m.Type == "path" {
			for _, a := range m.Args {
				globs = append(globs, a.Raw)
			}
		}
	}
	for _, in := range u.inlines {
		if in.typ == "path" {
			for _, a := range in.args {
				globs = append(globs, a.Raw)
			}
		}
	}
	return globs
}

// globSubsumes reports whether glob a matches a superset of paths matched by b
// (conservatively): identical patterns, or a prefix-wildcard `…/*` whose prefix
// is a prefix of b.
func globSubsumes(a, b string) bool {
	if a == b {
		return true
	}
	if strings.HasSuffix(a, "/*") {
		prefix := strings.TrimSuffix(a, "*") // keep the trailing slash
		return strings.HasPrefix(b, prefix)
	}
	if a == "*" || a == "/*" {
		return true
	}
	return false
}
