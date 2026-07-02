package pipeline

import "github.com/cadi-sh/cadish/internal/cadishfile"

// registry.go is THE authoritative name→behavior table for the two Cadishfile
// extension seams — DIRECTIVES and MATCHERS. Before this file the metadata for a name
// was scattered across a dozen hand-maintained switches in six packages (compile.go's
// directive switch, matcher.go's matcherType/compileMatcher, view.go's
// matcherKindKeyword, check/catalog.go's directivePhase/directiveUsages, edgeir's
// serverOnlyEdgeKinds, …). Adding one matcher meant editing 8–10 sites; forgetting one
// was a SILENT bug (a fall-through returning a zero value), not a build failure.
//
// This table single-sources the NAME SETS and PER-NAME METADATA. Consumers derive
// from it (matcherType, matcherKindKeyword, check.directivePhase, edgeir's server-only
// set) and a battery of guard tests (registry_guard_test.go, and the conformance /
// edgeir lockstep tests) makes "you added a name in one place and forgot another" a
// RED BUILD instead of a silent mis-projection.
//
// SCOPE (per CAD-59 / arch-review §5 R3): the table carries metadata and drives the
// cheap string↔kind dispatch (matcherType / matcherKindKeyword). It deliberately does
// NOT carry closures over unexported compile state — the per-directive compile logic
// stays in compile.go's switch (its single-lowering rewrite is CAD-60). Forcing every
// consumer through dynamic dispatch was the CAD-61 anti-pattern; this table's job is to
// make the name sets single-sourced and the omission class impossible, not to abolish
// the switch.

// ---------------------------------------------------------------------------
// Matcher seam
// ---------------------------------------------------------------------------

// EdgeClass classifies whether a matcher kind can be faithfully evaluated by the Cadish
// Edge worker's JavaScript runtime, or has no edge analogue and must be delegated to the
// Cadish server behind (fail-closed at the edge).
type EdgeClass string

const (
	// EdgeNative: the kind is a pure function of request/response data the worker already
	// parses; the projector emits it and the JS matchOne evaluates it 1:1 with the server.
	EdgeNative EdgeClass = "native"
	// EdgeServerOnly: the kind resolves state that only exists on the Cadish server (live
	// lb-pool health, the trusted-proxy real client IP). The projector marks it ServerOnly
	// and DELEGATES every directive that references it; the worker fails CLOSED. This is the
	// set edgeir.serverOnlyEdgeKinds derives from (kept in lockstep by a guard test).
	EdgeServerOnly EdgeClass = "server-only"
)

// MatcherSpec is one row of the matcher catalog: everything a consumer needs to know
// about a matcher keyword without a switch of its own.
type MatcherSpec struct {
	// Keyword is the Cadishfile type spelling (`path`, `header_present`, …). It is the
	// key matcherType() resolves; the full set MUST equal cadishfile.DefaultMatcherTypes
	// (asserted by TestMatcherTableMatchesCatalog).
	Keyword string
	// kind is the internal matcherKind this keyword compiles to.
	kind matcherKind
	// EdgeKind is the matcher-kind name the projector emits into the edge IR and that
	// matcherKindKeyword returns. It equals Keyword for every matcher EXCEPT
	// `header_present`, which projects as a values-less `header` (the edge `header` case
	// treats empty values as presence, so no new edge kind is needed).
	EdgeKind string
	// Inline reports whether the keyword is a PLAIN/INLINE matcher type — one matcherType()
	// resolves and compileMatcher builds. It is false ONLY for the two definition-only forms
	// (`classify`, `all`) whose `@name classify {…}` / `@name all @a @b` defs are compiled
	// through the deferred resolver passes in Compile, never through compileMatcher. A false
	// here is why `header classify …` is not accepted as an inline scope (isMatcherType is
	// false for it) — matching the pre-table behavior exactly.
	Inline bool
	// Edge is the edge-projection class (native vs server-only/delegate).
	Edge EdgeClass
	// Response reports whether the kind evaluates against the ORIGIN RESPONSE rather than
	// the request (content_type / resp_header / set_cookie). Such a matcher may scope only
	// response/DELIVER directives; isResponsePhaseKind derives from this.
	Response bool
	// ArgForm is a one-line human hint of the argument shape (for docs / diagnostics).
	ArgForm string
}

// matcherSpecs is THE matcher catalog. ORDER MIRRORS cadishfile.DefaultMatcherTypes so
// the two are easy to diff (a guard asserts the SETS are equal regardless of order).
var matcherSpecs = []MatcherSpec{
	{Keyword: "path", kind: kindPath, EdgeKind: "path", Inline: true, Edge: EdgeNative, ArgForm: "PATTERN…"},
	{Keyword: "path_regex", kind: kindPathRegex, EdgeKind: "path_regex", Inline: true, Edge: EdgeNative, ArgForm: "RE2"},
	{Keyword: "host", kind: kindHost, EdgeKind: "host", Inline: true, Edge: EdgeNative, ArgForm: "HOST…"},
	{Keyword: "host_regex", kind: kindHostRegex, EdgeKind: "host_regex", Inline: true, Edge: EdgeNative, ArgForm: "RE2"},
	{Keyword: "header", kind: kindHeader, EdgeKind: "header", Inline: true, Edge: EdgeNative, ArgForm: "NAME [VALUE…]"},
	// header_present projects as a values-less `header` (EdgeKind "header").
	{Keyword: "header_present", kind: kindHeaderPresent, EdgeKind: "header", Inline: true, Edge: EdgeNative, ArgForm: "NAME"},
	{Keyword: "header_regex", kind: kindHeaderRegex, EdgeKind: "header_regex", Inline: true, Edge: EdgeNative, ArgForm: "NAME RE2"},
	{Keyword: "method", kind: kindMethod, EdgeKind: "method", Inline: true, Edge: EdgeNative, ArgForm: "METHOD…"},
	{Keyword: "upstream", kind: kindUpstream, EdgeKind: "upstream", Inline: true, Edge: EdgeNative, ArgForm: "NAME…"},
	{Keyword: "content_type", kind: kindContentType, EdgeKind: "content_type", Inline: true, Edge: EdgeNative, Response: true, ArgForm: "MEDIA-TYPE…"},
	{Keyword: "resp_header", kind: kindRespHeader, EdgeKind: "resp_header", Inline: true, Edge: EdgeNative, Response: true, ArgForm: "NAME [VALUE|*…]"},
	{Keyword: "cookie", kind: kindCookie, EdgeKind: "cookie", Inline: true, Edge: EdgeNative, ArgForm: "NAME[*] [VALUE…]"},
	{Keyword: "cookie_json", kind: kindCookieJSON, EdgeKind: "cookie_json", Inline: true, Edge: EdgeNative, ArgForm: "NAME PATH [VALUE…]"},
	{Keyword: "header_json", kind: kindHeaderJSON, EdgeKind: "header_json", Inline: true, Edge: EdgeNative, ArgForm: "NAME PATH [VALUE…]"},
	{Keyword: "set_cookie", kind: kindSetCookie, EdgeKind: "set_cookie", Inline: true, Edge: EdgeNative, Response: true, ArgForm: "[NAME…]"},
	// classify / all are DEFINITION-ONLY forms (Inline:false) — compiled by the deferred
	// resolver passes in Compile, never by compileMatcher. Both project edge-native.
	{Keyword: "classify", kind: kindClassify, EdgeKind: "classify", Inline: false, Edge: EdgeNative, ArgForm: "{TOKEN}(!)=VALUE"},
	{Keyword: "geo", kind: kindGeo, EdgeKind: "geo", Inline: true, Edge: EdgeNative, ArgForm: "country|continent|region VALUE…"},
	{Keyword: "query_present", kind: kindQueryPresent, EdgeKind: "query_present", Inline: true, Edge: EdgeNative, ArgForm: "NAME[+]|GLOB…"},
	{Keyword: "query", kind: kindQuery, EdgeKind: "query", Inline: true, Edge: EdgeNative, ArgForm: "NAME [VALUE…]"},
	// ip / upstream_healthy are SERVER-ONLY at the edge (no analogue) — delegated, fail-closed.
	{Keyword: "ip", kind: kindIP, EdgeKind: "ip", Inline: true, Edge: EdgeServerOnly, ArgForm: "IP|CIDR…"},
	{Keyword: "all", kind: kindAll, EdgeKind: "all", Inline: false, Edge: EdgeNative, ArgForm: "@a !@b …"},
	{Keyword: "upstream_healthy", kind: kindUpstreamHealthy, EdgeKind: "upstream_healthy", Inline: true, Edge: EdgeServerOnly, ArgForm: "POOL…"},
}

// The derived lookup maps (built once at init). They are what matcherType /
// matcherKindKeyword / isResponsePhaseKind / the server-only set now dispatch through,
// so there is exactly ONE place a matcher's metadata is written: matcherSpecs.
var (
	matcherKindByKeyword = map[string]matcherKind{} // Keyword → kind (Inline entries only)
	matcherKeywordByKind = map[matcherKind]string{} // kind → EdgeKind (all entries)
	responsePhaseKindSet = map[matcherKind]bool{}   // kind → response-phase?
	serverOnlyKindSet    = map[matcherKind]bool{}   // kind → server-only (delegated at edge)?
)

func init() {
	for _, s := range matcherSpecs {
		if s.Inline {
			matcherKindByKeyword[s.Keyword] = s.kind
		}
		matcherKeywordByKind[s.kind] = s.EdgeKind
		if s.Response {
			responsePhaseKindSet[s.kind] = true
		}
		if s.Edge == EdgeServerOnly {
			serverOnlyKindSet[s.kind] = true
		}
	}
}

// MatcherSpecs returns a copy of the matcher catalog for external consumers (check,
// docs tooling). The internal kind field is unexported, so callers see only the stable
// metadata.
func MatcherSpecs() []MatcherSpec {
	out := make([]MatcherSpec, len(matcherSpecs))
	copy(out, matcherSpecs)
	return out
}

// ServerOnlyMatcherKeywords returns the set of matcher-kind names (as they appear in the
// edge IR) that have NO edge runtime analogue: the projector marks them ServerOnly and
// delegates every referencing directive, and the worker fails CLOSED. edgeir derives its
// serverOnlyEdgeKinds from this, keeping the two in lockstep (a guard asserts equality).
func ServerOnlyMatcherKeywords() map[string]bool {
	out := make(map[string]bool, len(matcherSpecs))
	for _, s := range matcherSpecs {
		if s.Edge == EdgeServerOnly {
			out[s.EdgeKind] = true
		}
	}
	return out
}

// ---------------------------------------------------------------------------
// Directive seam
// ---------------------------------------------------------------------------

// DirectivePhase is the lifecycle phase a directive runs in. It is the canonical,
// pipeline-owned phase (pipeline is what EXECUTES the directive), from which
// check.directivePhase derives its per-directive cost phase.
type DirectivePhase string

const (
	// DirectiveSetup: parse-once configuration (tls, cache, upstream, the global blocks).
	// No per-request cost.
	DirectiveSetup DirectivePhase = "setup"
	// DirectiveRECV: the request phase, before the cache key / lookup / origin (respond,
	// route, pass, the security gate, cookie_allow, …).
	DirectiveRECV DirectivePhase = "recv"
	// DirectiveKEY: builds the cache key (cache_key).
	DirectiveKEY DirectivePhase = "key"
	// DirectiveORIGIN: runs on a miss against the origin response (cache_ttl, storage).
	DirectiveORIGIN DirectivePhase = "origin"
	// DirectiveDELIVER: the response phase (header, strip_cookies, cors, replace, encode).
	DirectiveDELIVER DirectivePhase = "deliver"
)

// DirectiveSpec is one row of the directive catalog. It carries the metadata that used
// to be duplicated across compile.go, check/catalog.go and the config layer. Whether the
// directive is GLOBAL-ONLY is NOT stored here — it is DERIVED from the authoritative
// cadishfile.GlobalBlockDirectives allowlist (see Global), so the two can never drift.
type DirectiveSpec struct {
	// Name is the directive keyword. The full set MUST equal cadishfile.DefaultDirectives
	// (asserted by TestDirectiveTableMatchesCatalog).
	Name string
	// Phase is the lifecycle phase the directive runs in (check derives its cost phase).
	Phase DirectivePhase
	// ArgForm is a one-line human hint of the argument shape (for docs / diagnostics).
	ArgForm string
	// DocsAnchor is the slug of the directive's section in docs/cadishfile-reference.md.
	DocsAnchor string
}

// Global reports whether the directive is a GLOBAL-ONLY block (read from the leading
// options block; rejected inside a site body). It is derived from the single-sourced
// cadishfile.GlobalBlockDirectives allowlist so this table never re-enumerates the set.
func (s DirectiveSpec) Global() bool { return cadishfile.IsGlobalBlockDirective(s.Name) }

// directiveSpecs is THE directive catalog. ORDER MIRRORS cadishfile.DefaultDirectives so
// the two are easy to diff (a guard asserts the SETS are equal regardless of order).
var directiveSpecs = []DirectiveSpec{
	{Name: "tls", Phase: DirectiveSetup, ArgForm: "acme|cert…|off [hsts]", DocsAnchor: "tls"},
	{Name: "cache", Phase: DirectiveSetup, ArgForm: "{ ram…; disk…; … }", DocsAnchor: "cache"},
	{Name: "upstream", Phase: DirectiveSetup, ArgForm: "NAME { to ADDR… }", DocsAnchor: "upstream"},
	{Name: "cluster", Phase: DirectiveSetup, ArgForm: "NAME { peer…; to… }", DocsAnchor: "cluster"},
	{Name: "origin", Phase: DirectiveSetup, ArgForm: "ADDR | chain …", DocsAnchor: "origin"},
	{Name: "pass", Phase: DirectiveRECV, ArgForm: "@scope | COND", DocsAnchor: "pass"},
	{Name: "upgrade", Phase: DirectiveRECV, ArgForm: "@scope", DocsAnchor: "upgrade"},
	{Name: "cache_key", Phase: DirectiveKEY, ArgForm: "[SELECTOR] TOKEN…", DocsAnchor: "cache_key"},
	{Name: "cache_ttl", Phase: DirectiveORIGIN, ArgForm: "[SELECTOR] ttl|from_header|hit_for_miss …", DocsAnchor: "cache_ttl"},
	{Name: "cache_unsafe", Phase: DirectiveSetup, ArgForm: "(no args)", DocsAnchor: "cache_unsafe"},
	{Name: "cache_credentialed", Phase: DirectiveRECV, ArgForm: "@scope | COND", DocsAnchor: "cache_credentialed"},
	{Name: "client_cache_control", Phase: DirectiveSetup, ArgForm: "ignore", DocsAnchor: "client_cache_control"},
	{Name: "storage", Phase: DirectiveORIGIN, ArgForm: "SCOPE -> TARGET", DocsAnchor: "storage"},
	{Name: "lb", Phase: DirectiveSetup, ArgForm: "POLICY", DocsAnchor: "lb"},
	{Name: "sticky", Phase: DirectiveSetup, ArgForm: "cookie NAME | …", DocsAnchor: "sticky"},
	{Name: "host_header", Phase: DirectiveSetup, ArgForm: "VALUE", DocsAnchor: "host_header"},
	{Name: "sni", Phase: DirectiveSetup, ArgForm: "SERVER-NAME", DocsAnchor: "sni"},
	{Name: "http_reuse", Phase: DirectiveSetup, ArgForm: "never|…", DocsAnchor: "http_reuse"},
	{Name: "tls_insecure", Phase: DirectiveSetup, ArgForm: "(no args)", DocsAnchor: "tls_insecure"},
	{Name: "ca_file", Phase: DirectiveSetup, ArgForm: "PATH", DocsAnchor: "ca_file"},
	{Name: "alpn", Phase: DirectiveSetup, ArgForm: "PROTO…", DocsAnchor: "alpn"},
	{Name: "resolve", Phase: DirectiveSetup, ArgForm: "[INTERVAL] [nameserver IP…]", DocsAnchor: "resolve"},
	{Name: "header", Phase: DirectiveDELIVER, ArgForm: "[scope] [+/-]NAME [VALUE]", DocsAnchor: "header"},
	{Name: "strip_cookies", Phase: DirectiveDELIVER, ArgForm: "@scope | COND", DocsAnchor: "strip_cookies"},
	{Name: "cookie_allow", Phase: DirectiveRECV, ArgForm: "NAME…", DocsAnchor: "cookie_allow"},
	{Name: "route", Phase: DirectiveRECV, ArgForm: "SCOPE -> UPSTREAM", DocsAnchor: "route"},
	{Name: "rewrite", Phase: DirectiveRECV, ArgForm: "[@scope] OP …", DocsAnchor: "rewrite"},
	{Name: "respond", Phase: DirectiveRECV, ArgForm: "[on_error|@scope] STATUS [BODY]", DocsAnchor: "respond"},
	{Name: "redirect", Phase: DirectiveRECV, ArgForm: "[@scope|REGEX] CODE TARGET", DocsAnchor: "redirect"},
	{Name: "purge", Phase: DirectiveRECV, ArgForm: "when COND [regex EXPR]", DocsAnchor: "purge"},
	{Name: "cors", Phase: DirectiveDELIVER, ArgForm: "[@scope] { … }", DocsAnchor: "cors"},
	{Name: "import", Phase: DirectiveSetup, ArgForm: "PATH", DocsAnchor: "import"},
	{Name: "device_detect", Phase: DirectiveSetup, ArgForm: "{ … }", DocsAnchor: "device_detect"},
	{Name: "geo", Phase: DirectiveSetup, ArgForm: "{ database…; trust_proxy… }", DocsAnchor: "geo"},
	{Name: "trust_proxy", Phase: DirectiveSetup, ArgForm: "CIDR…", DocsAnchor: "trust_proxy"},
	{Name: "normalize", Phase: DirectiveSetup, ArgForm: "NAME { … }", DocsAnchor: "normalize"},
	{Name: "tenant", Phase: DirectiveSetup, ArgForm: "NAME | { … }", DocsAnchor: "tenant"},
	{Name: "replace", Phase: DirectiveDELIVER, ArgForm: "[@scope] OLD NEW", DocsAnchor: "replace"},
	{Name: "encode", Phase: DirectiveDELIVER, ArgForm: "gzip|br|…", DocsAnchor: "encode"},
	{Name: "classify", Phase: DirectiveSetup, ArgForm: "{TOKEN} { when … }", DocsAnchor: "classify"},
	{Name: "edge", Phase: DirectiveSetup, ArgForm: "{ … }", DocsAnchor: "edge"},
	{Name: "access_log", Phase: DirectiveSetup, ArgForm: "off", DocsAnchor: "access_log"},
	{Name: "strict_host", Phase: DirectiveSetup, ArgForm: "(no args)", DocsAnchor: "strict_host"},
	{Name: "admin", Phase: DirectiveSetup, ArgForm: "{ … }", DocsAnchor: "admin"},
	{Name: "proxy_protocol", Phase: DirectiveSetup, ArgForm: "{ trust … }", DocsAnchor: "proxy_protocol"},
	{Name: "security", Phase: DirectiveSetup, ArgForm: "{ audit_log … }", DocsAnchor: "security"},
	{Name: "server", Phase: DirectiveSetup, ArgForm: "{ maxconn…; read_timeout… }", DocsAnchor: "server"},
	{Name: "allow", Phase: DirectiveRECV, ArgForm: "TERMS [monitor]", DocsAnchor: "allow"},
	{Name: "deny", Phase: DirectiveRECV, ArgForm: "TERMS [monitor]", DocsAnchor: "deny"},
	{Name: "block", Phase: DirectiveRECV, ArgForm: "TERMS [monitor]", DocsAnchor: "block"},
	{Name: "monitor", Phase: DirectiveSetup, ArgForm: "on|off", DocsAnchor: "monitor"},
	{Name: "rate_limit", Phase: DirectiveRECV, ArgForm: "[@scope] RATE [burst N] [key …]", DocsAnchor: "rate_limit"},
}

// ---------------------------------------------------------------------------
// Setup-directive lowering seam (CAD-60)
// ---------------------------------------------------------------------------

// SetupLowering names WHERE a setup-phase directive's meaning is lowered — the single
// typed consumer that turns its AST into behavior. Arch review §5 R1 named the recurring
// check≠run root cause: setup semantics were re-derived in independent walks, one of them
// a hand-mirror (config.validateOriginStructure) kept in sync by hand. CAD-60 deleted
// that mirror by giving check and run ONE origin lowering; this table makes the omission
// class a RED BUILD: TestEverySetupDirectiveHasLowering asserts every DirectiveSetup row
// points at a lowering owner (or an explicit not-standalone-lowered marker with a reason),
// so a NEW setup directive can't merge with its meaning silently re-derived in a third
// place. See developer-docs/specs/single-lowering.md.
type SetupLowering string

const (
	// LowerConfigOrigins: config.lowerOne / walkUpstreamDirectives — the CAD-60
	// unification. Build (buildOrigins) and check (ValidateStructure → lowerOrigins)
	// consume the SAME lowering; the former validateOriginStructure hand-mirror is gone.
	LowerConfigOrigins SetupLowering = "config:origins"
	// LowerConfigCache: config.parseCacheBlock — the pure, side-effect-free half of
	// buildStore, already shared by ValidateStructure.
	LowerConfigCache SetupLowering = "config:cache"
	// LowerConfigTLS: tlsacme.SiteConfigFromSite → the typed tlsacme.SiteConfig, consumed
	// by both buildSite and every check TLS pass (the reference model).
	LowerConfigTLS SetupLowering = "config:tls"
	// LowerConfigGeo: config.buildGeo (openFiles-gated source build), shared by
	// ValidateStructure at openFiles=false.
	LowerConfigGeo SetupLowering = "config:geo"
	// LowerConfigTrustProxy: config.buildSiteTrustProxies.
	LowerConfigTrustProxy SetupLowering = "config:trust_proxy"
	// LowerConfigGlobal: a leading-options-block *FromFile constructor
	// (admin/security/proxy_protocol/server/access_log/strict_host), run identically by
	// loadFromSource and validateStructure.
	LowerConfigGlobal SetupLowering = "config:global"
	// LowerConfigPoolInner: an INNER knob of an upstream/cluster pool block (lb, sticky,
	// host_header, sni, http_reuse, tls_insecure, ca_file, alpn, resolve). It is lowered
	// by config.lowerOne AS PART OF the enclosing pool's spec — it has no standalone
	// top-level lowering, and this tag records that (not-standalone, with the pool as
	// owner) so the guard doesn't mistake it for an un-lowered directive.
	LowerConfigPoolInner SetupLowering = "config:pool-inner"
	// LowerPipeline: pipeline.Compile lowers it into the *Pipeline. These are "setup"
	// only in the COST sense (parse-once, no per-request cost); their MEANING is the
	// request/key half the pipeline owns — cache_unsafe, client_cache_control,
	// device_detect, normalize, tenant, classify, edge, monitor.
	LowerPipeline SetupLowering = "pipeline"
	// LowerSplice: pipeline.SpliceImports expands it before any lowering runs (import).
	LowerSplice SetupLowering = "splice"
)

// knownSetupLowerings is the closed set of valid SetupLowering tags
// (TestSetupLoweringValuesKnown rejects a typo'd tag).
var knownSetupLowerings = map[SetupLowering]bool{
	LowerConfigOrigins: true, LowerConfigCache: true, LowerConfigTLS: true,
	LowerConfigGeo: true, LowerConfigTrustProxy: true, LowerConfigGlobal: true,
	LowerConfigPoolInner: true, LowerPipeline: true, LowerSplice: true,
}

// setupLoweringByName maps every DirectiveSetup directive to its lowering owner. It is
// the authoritative answer to "who turns this setup directive into behavior", extending
// the CAD-59 directive table. A DirectiveSetup row missing here (or an entry whose name
// is not a real setup directive) is a build failure via the guard tests, so the decision
// is forced at merge time and can never silently fall back to a hand-mirror.
var setupLoweringByName = map[string]SetupLowering{
	// origin layer — config.lowerOne (CAD-60)
	"upstream": LowerConfigOrigins,
	"cluster":  LowerConfigOrigins,
	"origin":   LowerConfigOrigins,
	// pool inner knobs — lowered as part of the enclosing pool's spec
	"lb":           LowerConfigPoolInner,
	"sticky":       LowerConfigPoolInner,
	"host_header":  LowerConfigPoolInner,
	"sni":          LowerConfigPoolInner,
	"http_reuse":   LowerConfigPoolInner,
	"tls_insecure": LowerConfigPoolInner,
	"ca_file":      LowerConfigPoolInner,
	"alpn":         LowerConfigPoolInner,
	"resolve":      LowerConfigPoolInner,
	// store / tls / geo / trust_proxy — already single-sourced config builders
	"cache":       LowerConfigCache,
	"tls":         LowerConfigTLS,
	"geo":         LowerConfigGeo,
	"trust_proxy": LowerConfigTrustProxy,
	// global option blocks — *FromFile constructors
	"admin":          LowerConfigGlobal,
	"security":       LowerConfigGlobal,
	"proxy_protocol": LowerConfigGlobal,
	"server":         LowerConfigGlobal,
	"access_log":     LowerConfigGlobal,
	"strict_host":    LowerConfigGlobal,
	// pipeline.Compile lowers these into the *Pipeline (request/key half)
	"cache_unsafe":         LowerPipeline,
	"client_cache_control": LowerPipeline,
	"device_detect":        LowerPipeline,
	"normalize":            LowerPipeline,
	"tenant":               LowerPipeline,
	"classify":             LowerPipeline,
	"edge":                 LowerPipeline,
	"monitor":              LowerPipeline,
	// import — spliced before lowering
	"import": LowerSplice,
}

// LookupSetupLowering returns the lowering owner of a setup directive. ok is false for a
// non-setup directive (or an unknown name).
func LookupSetupLowering(name string) (SetupLowering, bool) {
	l, ok := setupLoweringByName[name]
	return l, ok
}

// directiveSpecByName is the derived Name → spec index (built once at init).
var directiveSpecByName = map[string]DirectiveSpec{}

func init() {
	for _, s := range directiveSpecs {
		directiveSpecByName[s.Name] = s
	}
}

// DirectiveSpecs returns a copy of the directive catalog for external consumers (check
// derives its directivePhase map from it; docs tooling reads it).
func DirectiveSpecs() []DirectiveSpec {
	out := make([]DirectiveSpec, len(directiveSpecs))
	copy(out, directiveSpecs)
	return out
}

// LookupDirectiveSpec returns the spec for a directive name.
func LookupDirectiveSpec(name string) (DirectiveSpec, bool) {
	s, ok := directiveSpecByName[name]
	return s, ok
}
