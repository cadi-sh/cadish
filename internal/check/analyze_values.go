package check

import (
	"net"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/cadi-sh/cadish/internal/cadishfile"
	"github.com/cadi-sh/cadish/internal/config"
	"github.com/cadi-sh/cadish/internal/geo"
	"github.com/cadi-sh/cadish/internal/lb"
)

// This file holds the value/structure validators for block directives (cache,
// admin, upstream/cluster, geo, health) — the validateXxxBlock family dispatched by
// validateValues via the directiveValidators registry, plus their local helpers.
// Split out of analyze.go (CAD-58); pure code move, no logic change.

// validateCacheBlock validates the byte-size literals in a `cache { … }` block: the
// size is `ram`'s first arg and `disk`'s second (path then size).
func validateCacheBlock(d *cadishfile.Directive, rep *Report) {
	for _, bn := range d.Block {
		bd, ok := bn.(*cadishfile.Directive)
		if !ok {
			continue
		}
		var size *cadishfile.Arg
		switch bd.Name {
		case "ram":
			if len(bd.Args) >= 1 {
				size = &bd.Args[0]
			}
		case "disk":
			if len(bd.Args) >= 2 {
				size = &bd.Args[1]
			}
		}
		if size == nil {
			continue
		}
		v, err := config.ParseSize(size.Raw)
		if err != nil {
			rep.Diagnostics = append(rep.Diagnostics, newDiag(SevError, size.Pos, "invalid-size", "cache: %s: %v", bd.Name, err))
			continue
		}
		// A zero-size RAM tier is accepted and the site still serves, but it can hold
		// nothing — every cacheable response that would land in RAM is discarded, so
		// the site effectively caches nothing in RAM (a misconfiguration, not an error).
		if bd.Name == "ram" && v == 0 {
			rep.Diagnostics = append(rep.Diagnostics, newDiag(SevWarning, size.Pos, "zero-ram-tier",
				"cache { ram 0 } sets a zero-size RAM tier: it caches nothing in RAM (every RAM-bound object is discarded). Set a real budget (e.g. `ram 256MiB`) or remove the `ram` line to use the default"))
		}
	}
}

// validateZeroDiskRouting warns when config ROUTES objects to the disk tier while
// the effective disk budget is zero — an explicit `cache { disk PATH 0 }` or no
// `disk` line at all (the budget defaults to 0). A zero disk budget ALONE is fine
// (it is the default for every RAM-only site; warning on it would be noise), but
// combined with a `storage <sel> -> disk` rule or a `cache { tier .ext -> disk }`
// hint it is a misconfiguration: the disk tier can hold nothing, so the routed
// objects silently fall back to RAM (the store's cached-NOWHERE safety net) and
// anything over the per-object RAM cap is never cached at all — the operator asked
// for the big tier and got nothing (CAD-13 / DISK0-WARN). The budget/route pairing
// is per body scope, matching buildStore (each site builds its store from its own
// `cache` block).
func validateZeroDiskRouting(nodes []cadishfile.Node, rep *Report) {
	// Effective disk budget, single-sourced from config so the "budget is 0" notion
	// here can never drift from buildStore: config.DiskBudgetFromNodes runs the same
	// last-wins-over-parseable-`disk` walk parseCacheBlock does, but tolerantly — a
	// malformed size (already reported by validateCacheBlock as invalid-size) is
	// skipped rather than fatal, since the check path runs on raw []Node.
	if diskBytes, _ := config.DiskBudgetFromNodes(nodes); diskBytes > 0 {
		return
	}
	var diskRoutes []*cadishfile.Directive // every `storage … -> disk` / `tier … -> disk`
	for _, n := range nodes {
		d, ok := n.(*cadishfile.Directive)
		if !ok {
			continue
		}
		switch d.Name {
		case "cache":
			for _, bn := range d.Block {
				if bd, ok := bn.(*cadishfile.Directive); ok && bd.Name == "tier" && arrowTarget(bd.Args) == "disk" {
					diskRoutes = append(diskRoutes, bd)
				}
			}
		case "storage":
			if arrowTarget(d.Args) == "disk" {
				diskRoutes = append(diskRoutes, d)
			}
		}
	}
	for _, d := range diskRoutes {
		what := "`storage … -> disk` routes matching objects to"
		if d.Name == "tier" {
			what = "`cache { tier … -> disk }` places these extensions on"
		}
		rep.Diagnostics = append(rep.Diagnostics, newDiag(SevWarning, d.Pos, "zero-disk-tier",
			"%s the disk tier, but the disk budget is 0 (an explicit `disk PATH 0`, or no `disk` line — 0 is the default): a zero-budget disk tier stores nothing, so these objects fall back to RAM and anything over the per-object RAM cap (64 MiB) is never cached at all. Give the disk tier a real budget (e.g. `cache { disk /var/cache/cadish 100GiB }`) or route them to `ram`", what))
	}
}

// arrowTarget returns the token after a rule's `->` ("" when there is none), i.e.
// the ram|disk target of a `storage <sel> -> tier` or `tier .ext… -> tier` line. It
// is a thin reader over argsAfter (the shared arrow scanner): argsAfter yields the
// suffix following the first `->`, so an absent or trailing `->` leaves nothing to
// read and this returns "".
func arrowTarget(args []cadishfile.Arg) string {
	if after := argsAfter(args, "->"); len(after) > 0 {
		return after[0].Raw
	}
	return ""
}

// validateAdminBlock validates the bind address in an `admin { listen … }` block.
func validateAdminBlock(d *cadishfile.Directive, rep *Report) {
	for _, bn := range d.Block {
		bd, ok := bn.(*cadishfile.Directive)
		if !ok || bd.Name != "listen" || len(bd.Args) != 1 {
			continue
		}
		if err := config.ValidateListenAddr(bd.Args[0].Raw); err != nil {
			rep.Diagnostics = append(rep.Diagnostics, newDiag(SevError, bd.Args[0].Pos, "invalid-listen", "admin: %v", err))
		}
	}
}

// statusRuleKeywords are the directive keywords that END the `status CODE…` selector
// of a `cache_ttl`/`storage` rule (everything before the first keyword is a code).
var statusRuleKeywords = map[string]bool{
	"ttl": true, "grace": true, "max_stale": true, "from_header": true,
	"hit_for_miss": true, "->": true,
}

// validateDeadStatusRule warns when a `cache_ttl status <code…>` (with a caching
// keyword: ttl/from_header) or `storage status <code…> -> tier` rule selects a 3xx
// REDIRECT status, which cadish never caches through ANY path — the success path
// stores only 200, and the origin-error path only 4xx/5xx (D6). So a rule like
// `cache_ttl status 301 ttl 1h` looks like it caches redirects but is silently dead.
// 4xx/5xx are NOT flagged: an explicit positive `status <code>` selector DOES make
// them storable (the operator opting into negative/error caching). The `status not …`
// form, a `@scope`/`default` selector, and a `hit_for_miss`-only rule (a deliberate
// don't-store decision) are intentionally NOT flagged.
func validateDeadStatusRule(d *cadishfile.Directive, rep *Report) {
	if len(d.Args) < 2 || d.Args[0].Raw != "status" || d.Args[1].Raw == "not" {
		return
	}
	if d.Name == "cache_ttl" {
		// Only a STORE-intent rule (ttl / from_header) is dead on a non-cacheable
		// status; a hit_for_miss rule is a valid non-store decision.
		store := false
		for _, a := range d.Args {
			if a.Raw == "ttl" || a.Raw == "from_header" {
				store = true
			}
		}
		if !store {
			return
		}
	}
	for _, a := range d.Args[1:] {
		if statusRuleKeywords[a.Raw] {
			break // reached the keyword/`->` section; codes are done
		}
		// 3xx redirects are the unambiguous dead case: never stored via any path.
		if n, err := strconv.Atoi(a.Raw); err == nil && n >= 300 && n <= 399 {
			rep.Diagnostics = append(rep.Diagnostics, newDiag(SevWarning, a.Pos, "dead-status-rule",
				"%s targets redirect status %s, which cadish never caches (3xx is stored through no path) — this rule is dead config and never takes effect",
				d.Name, a.Raw))
		}
	}
}

// validateCacheTTL validates the duration values in a `cache_ttl <selector> …`
// directive: `ttl DUR [grace DUR] [max_stale DUR]`, `from_header HEADER [grace DUR]
// [max_stale DUR]`, or `hit_for_miss DUR`. The selector (default / status … /
// @matcher) is skipped; only the keyword-introduced duration args are checked,
// reusing config.ParseDuration (the same parser the runtime compiler uses, so a
// value that lints clean also loads). It scans for the
// `ttl`/`grace`/`max_stale`/`hit_for_miss` keywords rather than re-deriving the
// selector length, which keeps it robust to selector shape without duplicating the
// compiler's grammar. (max_stale on hit_for_miss, and max_stale < grace, are
// rejected by the compiler — that semantic check is not duplicated here; this pass
// only validates each duration value parses.)
func validateCacheTTL(d *cadishfile.Directive, rep *Report) {
	for i := 0; i < len(d.Args); i++ {
		a := d.Args[i]
		switch a.Raw {
		case "ttl", "grace", "max_stale", "hit_for_miss":
			if i+1 >= len(d.Args) {
				continue // arity is reported elsewhere; nothing to validate
			}
			val := d.Args[i+1]
			if _, err := config.ParseDuration(val.Raw); err != nil {
				rep.Diagnostics = append(rep.Diagnostics, newDiag(SevError, val.Pos, "invalid-duration", "cache_ttl %s: %v", a.Raw, err))
			}
			i++ // consume the value
		}
	}
}

// poolDirectives is the set of valid inner keys of an `upstream NAME { … }` or
// `cluster NAME { … }` pool block. It mirrors the runtime parser's switch
// (internal/lb/parse.go parsePool) plus `sign` (CloudFront URL signing, attached
// to the pool by the config layer). A key not in this set is a typo footgun —
// e.g. `host_hedaer` silently falling back to the default Host (→ Apache 421) —
// so `cadish check` flags it (gap G4).
var poolDirectives = map[string]bool{
	// lb pool keys (internal/lb parsePool switch):
	"to": true, "policy": true, "lb": true, "sticky": true, "shard_by": true,
	"health": true, "timeout": true, "max_conns": true, "replicas": true,
	"sni": true, "http_reuse": true, "tls_insecure": true, "alpn": true, "resolve": true,
	// config-layer pool keys (internal/config origin.go): Host-header policy,
	// origin-TLS CA bundle, CloudFront signing, and S3-upstream bucket + credentials.
	"host_header": true, "ca_file": true, "sign": true,
	"bucket": true, "access_key": true, "secret_key": true, "region": true, "anonymous": true,
}

// clusterMembershipDirectives is the valid inner-key set of a `cluster { … }`
// MEMBERSHIP block (no name arg) — the multi-POP clustering feature, a different
// directive from a `cluster NAME { … }` pool. Kept distinct so the unknown-key
// lint does not false-positive on `self`/`region`/`mode`/`fallback`.
var clusterMembershipDirectives = map[string]bool{
	"self": true, "peers": true, "region": true, "mode": true, "fallback": true,
	"peer_store": true,
}

// validateUpstreamBlock validates the value-bearing directives inside an
// `upstream`/`cluster { … }` block: every `to …` backend target (URL syntax) and
// the duration args of `health … interval D`, `timeout … D`, and `sign … ttl D`.
// It reuses config.ParseUpstreamURL and config.ParseDuration so lint and runtime
// share one definition of valid target/duration syntax. It also flags any inner
// directive whose key is not in the known set (gap G4) — mirroring the top-level
// unknown-directive lint so a typo'd pool knob does not silently fall back to a
// default.
func validateUpstreamBlock(d *cadishfile.Directive, rep *Report) {
	// A `cluster { … }` with no name is the multi-POP MEMBERSHIP block, which has a
	// different inner vocabulary than a `cluster NAME { … }` pool.
	known := poolDirectives
	if d.Name == "cluster" && len(d.Args) == 0 {
		known = clusterMembershipDirectives
	}
	for _, bn := range d.Block {
		bd, ok := bn.(*cadishfile.Directive)
		if !ok {
			continue
		}
		if !known[bd.Name] {
			// An unknown pool key is rejected at the lb-build layer
			// (internal/lb/parse.go) and surfaced by the pre-flight gate as a
			// `build-error`; don't emit a second `unknown-directive` for it.
			continue
		}
		switch bd.Name {
		case "to":
			for _, a := range bd.Args {
				if err := config.ParseUpstreamURL(a.Raw, a.Pos); err != nil {
					rep.Diagnostics = append(rep.Diagnostics, newDiag(SevError, a.Pos, "invalid-upstream-url", "%s: %v", d.Name, err))
					continue
				}
				// PF-P3: a target ending in a bare ':' (e.g. `to http://localhost:`)
				// parses, but the empty port is almost certainly a missing-value typo
				// (often from a Caddy-style `{$PORT}` env default that did not exist —
				// see PF-D1). The runtime fills the scheme default port, so it is not a
				// hard error, but it is a footgun worth flagging.
				if hasEmptyPort(a.Raw) {
					rep.Diagnostics = append(rep.Diagnostics, newDiag(SevWarning, a.Pos, "empty-port",
						"%s: target %q ends in ':' with no port — the empty port is likely a typo (or an unset {$VAR} env default); the scheme's default port will be used", d.Name, a.Raw))
				}
			}
		case "health":
			validateKeyedDurations(bd, rep, d.Name+" health", "interval")
			validateHealthExpect(bd, rep, d.Name+" health")
			validateHealthWindow(bd, rep, d.Name+" health")
			validateHealthHost(d, bd, rep)
		case "timeout":
			validateKeyedDurations(bd, rep, d.Name+" timeout", "connect", "first_byte", "between_bytes")
		case "sign":
			validateKeyedDurations(bd, rep, d.Name+" sign", "ttl")
		}
	}

	// `resolve` (dynamic re-resolution interval / nameservers) only affects dns:// (and
	// k8s://) targets — it is a silent no-op on a pool whose every `to` is a static
	// http(s):// address. Flag it so an operator who expects periodic re-resolution of a
	// static target learns it has no effect (Finding 8).
	if resolveDir := firstSubDirective(d, "resolve"); resolveDir != nil && !poolHasDynamicTarget(d) {
		rep.Diagnostics = append(rep.Diagnostics, newDiag(SevWarning, resolveDir.Pos, "resolve-no-effect",
			"%s: `resolve` has no effect without a `dns://` (or `k8s://`) target — every `to` here is a static address, which is never re-resolved", d.Name))
	}
}

// firstSubDirective returns the first inner directive named name in d's block, or nil.
func firstSubDirective(d *cadishfile.Directive, name string) *cadishfile.Directive {
	for _, bn := range d.Block {
		if bd, ok := bn.(*cadishfile.Directive); ok && bd.Name == name {
			return bd
		}
	}
	return nil
}

// poolHasDynamicTarget reports whether any `to` target in the pool uses a dynamically
// re-resolved scheme (dns:// or k8s://) — the only targets the `resolve` knob governs.
func poolHasDynamicTarget(d *cadishfile.Directive) bool {
	for _, bn := range d.Block {
		bd, ok := bn.(*cadishfile.Directive)
		if !ok || bd.Name != "to" {
			continue
		}
		for _, a := range bd.Args {
			if strings.HasPrefix(a.Raw, "dns://") || strings.HasPrefix(a.Raw, "k8s://") {
				return true
			}
		}
	}
	return false
}

// hasEmptyPort reports whether a backend target token has a host authority ending
// in a bare ':' with no port digits (e.g. "http://localhost:" or "localhost:" or
// "http://localhost:/path"). It returns false for a real port ("…:8080"), for a
// portless host ("http://localhost"), and for an IPv6 literal whose ']' is the last
// authority byte ("http://[::1]"). Only the host:port boundary is inspected; query
// and fragment are ignored.
func hasEmptyPort(tok string) bool {
	s := tok
	// Drop a leading scheme "://" if present; otherwise the whole token is the
	// authority (bare host:port form).
	if i := strings.Index(s, "://"); i >= 0 {
		s = s[i+3:]
	}
	// The authority ends at the first '/', '?' or '#'.
	if i := strings.IndexAny(s, "/?#"); i >= 0 {
		s = s[:i]
	}
	// Strip userinfo if any.
	if i := strings.LastIndexByte(s, '@'); i >= 0 {
		s = s[i+1:]
	}
	// An IPv6 literal is wrapped in []; the port (if any) follows ']'. A trailing
	// ']' means no port at all.
	if j := strings.LastIndexByte(s, ']'); j >= 0 {
		return s[j+1:] == ":"
	}
	return strings.HasSuffix(s, ":")
}

// validateGeoBlock validates the value-bearing directives inside a `geo { … }` block:
// every `source maxmind PATH` must name a non-empty path that opens as a MaxMind DB
// (D40 value validation — same posture as the runtime's `geo.OpenMaxMind`, reused so a
// config that lints clean also loads). A missing/corrupt DB is flagged at LINT time
// with a file:line, instead of only failing fast at startup. The path is resolved
// relative to the Cadishfile dir, exactly like the runtime.
func validateGeoBlock(d *cadishfile.Directive, rep *Report, baseDir string) {
	for _, bn := range d.Block {
		bd, ok := bn.(*cadishfile.Directive)
		if !ok || bd.Name != "source" {
			continue
		}
		if len(bd.Args) < 2 || bd.Args[0].Raw != "maxmind" {
			continue // header/cidr forms (and arity) are validated elsewhere
		}
		pathArg := bd.Args[1]
		if pathArg.Raw == "" {
			rep.Diagnostics = append(rep.Diagnostics, newDiag(SevError, pathArg.Pos, "invalid-geo-source", "geo: source maxmind needs a .mmdb path"))
			continue
		}
		path := pathArg.Raw
		if !filepath.IsAbs(path) {
			path = filepath.Join(baseDir, path)
		}
		db, err := geo.OpenMaxMind(path)
		if err != nil {
			rep.Diagnostics = append(rep.Diagnostics, newDiag(SevError, pathArg.Pos, "invalid-geo-source", "geo: %v", err))
			continue
		}
		_ = db.Close()
	}
}

// validateKeyedDurations validates `KEY DUR` pairs within a directive's args for
// each of the given duration keywords, emitting an invalid-duration diagnostic
// positioned at the offending value. Non-matching keywords and their values are
// left to the runtime parser (this lint only checks duration syntax).
func validateKeyedDurations(bd *cadishfile.Directive, rep *Report, ctx string, keys ...string) {
	isKey := func(s string) bool {
		for _, k := range keys {
			if s == k {
				return true
			}
		}
		return false
	}
	for i := 0; i+1 < len(bd.Args); i++ {
		if !isKey(bd.Args[i].Raw) {
			continue
		}
		val := bd.Args[i+1]
		if _, err := config.ParseDuration(val.Raw); err != nil {
			rep.Diagnostics = append(rep.Diagnostics, newDiag(SevError, val.Pos, "invalid-duration", "%s %s: %v", ctx, bd.Args[i].Raw, err))
		}
	}
}

// validateHealthExpect validates the variadic `expect` acceptance list of a
// `health … expect TOKEN…` directive the same way the runtime parser does
// (internal/lb parseHealth) — each token must be an exact status code (100–599) or
// a class `Nxx` (1≤N≤5). A malformed token (`6xx`, `999`, `foo`) is flagged at LINT
// time with a file:line position, so a config that lints clean also loads (check≡run).
func validateHealthExpect(bd *cadishfile.Directive, rep *Report, ctx string) {
	for i := 0; i < len(bd.Args); i++ {
		if bd.Args[i].Raw != "expect" {
			continue
		}
		// `expect` is variadic: it consumes one or more acceptance tokens up to the
		// next health sub-key or end of args — mirror that span exactly.
		for i++; i < len(bd.Args) && !lb.HealthKeyword(bd.Args[i].Raw); i++ {
			a := bd.Args[i]
			if !lb.ValidateExpectToken(a.Raw) {
				rep.Diagnostics = append(rep.Diagnostics, newDiag(SevError, a.Pos, "invalid-health-expect",
					"%s expect: %q is not a status code or class (e.g. 200, 301, 2xx)", ctx, a.Raw))
			}
		}
		i-- // the outer loop's i++ re-checks the keyword we stopped on
	}
}

// validateHealthWindow flags an absurd `health … window N` at lint time with the SAME
// bound the runtime parser enforces (lb.MaxWindow), so a config that lints clean also
// loads (check≡run). An over-cap window would otherwise drive a ~2GB-per-backend
// `make([]bool, N)` at pool construction and fail only at `cadish run`. A non-integer
// window is left to the runtime parser's own error (this lint only checks magnitude).
func validateHealthWindow(bd *cadishfile.Directive, rep *Report, ctx string) {
	for i := 0; i+1 < len(bd.Args); i++ {
		if bd.Args[i].Raw != "window" {
			continue
		}
		val := bd.Args[i+1]
		n, err := strconv.Atoi(val.Raw)
		if err != nil {
			continue // non-integer window: runtime parser reports it
		}
		if n > lb.MaxWindow() {
			rep.Diagnostics = append(rep.Diagnostics, newDiag(SevError, val.Pos, "invalid-health-window",
				"%s window %d is too large (max %d)", ctx, n, lb.MaxWindow()))
		}
	}
}

// readyzHealthPath mirrors server.readyzPath ("/.cadish/readyz"), the reserved
// warm-readiness probe. It is intercepted before site selection and answered
// Host-agnostically, so a health probe pointed at it needs no Host source — the
// no-host warning below must not fire for it. (tlsacme mirrors the same constant.)
const readyzHealthPath = "/.cadish/readyz"

// validateHealthHost warns (does NOT error) when an active health probe would send
// an IP-literal Host to a backend — the CAD-44 footgun. The prober derives the Host
// through Config.probeHost: `health … host` → a fixed `host_header` value → `sni`
// (for HTTPS) → the `to` host. When NONE of the first three is set and a `to` target
// is an IP literal, the probe carries `Host: <ip>`; a name-based-vhost origin then
// answers 421/502, the probe never passes `expect`, and the backend starts (and
// stays) DOWN from boot — a total tier outage. This mirrors HAProxy's
// `http-check send … hdr Host <vhost>`. The reserved /.cadish/readyz probe is exempt
// (Host-agnostic). It is a warning, not an error, because probing an IP with the
// origin's own Host is legitimate for an origin that keys on IP.
func validateHealthHost(d, health *cadishfile.Directive, rep *Report) {
	// The reserved warm-readiness probe is answered before site selection, so it
	// works without a Host — never warn on it.
	if len(health.Args) >= 2 && health.Args[1].Raw == readyzHealthPath {
		return
	}
	// Any real Host source silences the warning.
	if healthHasHostToken(health) || hostHeaderNamesVhost(d) || upstreamHasSNI(d) {
		return
	}
	for _, bn := range d.Block {
		bd, ok := bn.(*cadishfile.Directive)
		if !ok || bd.Name != "to" {
			continue
		}
		for _, a := range bd.Args {
			if targetHostIsIPLiteral(a.Raw) {
				rep.Diagnostics = append(rep.Diagnostics, newDiag(SevWarning, health.Pos, "health-probe-no-host",
					"%s: health probes the IP-literal backend %q with no Host source (no `host` token, fixed `host_header`, or `sni`) — a name-based-vhost origin answers 421/502, so the backend starts DOWN; add `host <vhost>` to the health directive", d.Name, a.Raw))
				return
			}
		}
	}
}

// healthHasHostToken reports whether a `health` directive carries an explicit
// `host <name>` token. METHOD and PATH are positional (args 0,1); `host` is a keyed
// token after them, so it can only appear from index 2 on with a value following.
func healthHasHostToken(health *cadishfile.Directive) bool {
	for i := 2; i+1 < len(health.Args); i++ {
		if health.Args[i].Raw == "host" {
			return true
		}
	}
	return false
}

// hostHeaderNamesVhost reports whether the pool's `host_header` sets a FIXED Host
// value — the only form that names a concrete vhost for the probe. `preserve` and
// `origin` (and an accidental matcher ref) do not, so they do not silence the
// no-host warning.
func hostHeaderNamesVhost(d *cadishfile.Directive) bool {
	hh := firstSubDirective(d, "host_header")
	if hh == nil || len(hh.Args) != 1 {
		return false
	}
	v := hh.Args[0].Raw
	return v != "" && v != "preserve" && v != "origin" && !strings.HasPrefix(v, "@")
}

// upstreamHasSNI reports whether the pool sets a usable `sni <name>`.
func upstreamHasSNI(d *cadishfile.Directive) bool {
	sni := firstSubDirective(d, "sni")
	return sni != nil && len(sni.Args) == 1 && sni.Args[0].Raw != "" && !strings.HasPrefix(sni.Args[0].Raw, "@")
}

// targetHostIsIPLiteral reports whether a `to` target's host authority is an IP
// literal (v4 or bracketed v6) rather than a DNS name. dns:// and k8s:// targets are
// names by construction, so only static http(s):// (and bare host:port) targets can
// be literals. Malformed tokens are reported elsewhere; this only classifies the host.
func targetHostIsIPLiteral(tok string) bool {
	s := tok
	if i := strings.Index(s, "://"); i >= 0 {
		s = s[i+3:]
	}
	if i := strings.IndexAny(s, "/?#"); i >= 0 {
		s = s[:i]
	}
	if i := strings.LastIndexByte(s, '@'); i >= 0 {
		s = s[i+1:]
	}
	host := s
	if strings.HasPrefix(s, "[") { // bracketed IPv6, optional :port after ']'
		if j := strings.IndexByte(s, ']'); j >= 0 {
			host = s[1:j]
		}
	} else if k := strings.LastIndexByte(s, ':'); k >= 0 {
		host = s[:k]
	}
	return net.ParseIP(host) != nil
}
