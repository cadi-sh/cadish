package check

import (
	"strings"

	"github.com/cadi-sh/cadish/internal/cadishfile"
)

// This file holds the cache-key / cookie / caching site detectors — default-key,
// normalize/device token liveness, forwarded-class keying, unbounded key tokens,
// cookie_allow keying, cache_credentialed, and the derives_from / cookie-forward cookie
// analyses. Split out of analyze.go (CAD-58); pure code move, no logic change.

// detectDefaultKeyOmitsQuery warns when a site CACHES responses (a store-intent
// `cache_ttl` rule) but defines NO `cache_key` at all, so it falls back to the default
// key `method host path` — which OMITS the query string. Two requests differing only in
// the query (`/api?id=1` vs `/api?id=2`) then collide on one cache entry. Varnish hashes
// the query by default, so a migrating operator silently gets cross-query content (R04).
//
// Scope is deliberately the DEFAULT-KEY case only (no `cache_key` directive): an operator
// who wrote ANY explicit `cache_key` made a choice, so this never second-guesses an
// explicit key (keeps existing explicit-`cache_key` configs untouched and the warning
// low-noise — see ADR D93). It is advisory: a site that genuinely does not vary by query
// (static assets) is safe to leave as-is; the message says so.
func detectDefaultKeyOmitsQuery(body []cadishfile.Node, sr *SiteReport) {
	hasCacheKey := false
	var firstStoreTTL *cadishfile.Directive
	for _, n := range body {
		d, ok := n.(*cadishfile.Directive)
		if !ok {
			continue
		}
		switch d.Name {
		case "cache_key":
			hasCacheKey = true
		case "cache_ttl":
			if firstStoreTTL == nil && cacheTTLStores(d) {
				firstStoreTTL = d
			}
		}
	}
	if hasCacheKey || firstStoreTTL == nil {
		return
	}
	sr.add(SevWarning, firstStoreTTL.Pos, "default-key-omits-query",
		"this site caches responses (cache_ttl) but defines no cache_key, so the default key is `method host path` — it OMITS the query string, so e.g. /api?id=1 and /api?id=2 share ONE cache entry (collide). Varnish hashes the query by default: if responses vary by query add `cache_key method host path query` (or `query_allow …` to key only some params, `query_strip …` to drop tracking params); if they do not vary by query, this is safe to ignore")
}

// cacheTTLStores reports whether a `cache_ttl` rule is STORE-intent — it carries a `ttl`
// or `from_header` action (so a matching response is cached). A `hit_for_miss`-only rule
// is a deliberate DON'T-store decision and does not count. Mirrors validateDeadStatusRule.
func cacheTTLStores(d *cadishfile.Directive) bool {
	for _, a := range d.Args {
		if a.Raw == "ttl" || a.Raw == "from_header" {
			return true
		}
	}
	return false
}

// detectUnusedNormalizeToken warns when a site defines a `normalize NAME { … }` bucket
// whose {NAME} cache-key token appears in NO cache_key recipe. A user normalizer's ONLY
// effect is to supply that bounded {NAME} token to a cache_key — it is referenced
// nowhere else (a header template uses {classify.NAME}/{host}/…, never a bare normalizer
// token; only cache_key resolves a bare {NAME} to a normalizer — see
// pipeline.compileKeyToken). So a normalize that is never keyed is DEAD config: the
// operator built a bucket to make the cache vary on it but, having forgotten the {NAME}
// token, the cache silently DOES NOT vary on it (it over-collapses across what should be
// distinct buckets) with no signal. This is the normalizer analog of `unused-matcher`.
// The fix is to add {NAME} to a cache_key recipe, or drop the normalize block. The
// synthetic top-level (a bare imported fragment with no sites) is skipped — a library
// legitimately defines normalizers for its importer to key on.
func detectUnusedNormalizeToken(body []cadishfile.Node, sr *SiteReport) {
	if len(sr.Addresses) == 1 && sr.Addresses[0] == "(top-level)" {
		return
	}
	keyed := map[string]bool{} // {NAME} tokens referenced by any cache_key recipe
	for _, n := range body {
		d, ok := n.(*cadishfile.Directive)
		if !ok || d.Name != "cache_key" {
			continue
		}
		for _, a := range d.Args {
			if name, ok := classifyTokenNameOf(a.Raw); ok {
				keyed[name] = true
			}
		}
	}
	for _, n := range body {
		d, ok := n.(*cadishfile.Directive)
		if !ok || d.Name != "normalize" || len(d.Args) < 1 {
			continue
		}
		name := d.Args[0].Raw
		if name == "" || keyed[name] {
			continue
		}
		sr.add(SevWarning, d.Pos, "unused-normalize-token",
			"normalize %q is defined but its {%s} token is not used in any cache_key recipe — the bucket is computed for nothing, so the cache silently does NOT vary on it (it over-collapses the values you meant to separate). Add {%s} to a `cache_key` recipe (e.g. `cache_key host path {%s}`), or remove the `normalize` block",
			name, name, name, name)
	}
}

// detectUnusedDeviceDetect warns when a site configures `device_detect { … }` but the
// {device} token is referenced NOWHERE — not in a cache_key recipe AND not reflected in
// any header value or redirect target. {device} IS a header/redirect template placeholder
// (see pipeline.TemplateEnv.named, "device"), so reflecting it (`header X-Device {device}`)
// is a legitimate use even without keying. A device_detect referenced nowhere is dead
// config: the operator customized the device buckets but left the token unused, so the
// classifier is computed for nothing. The fix is to reference {device} (in a cache_key
// recipe or a header/redirect), or remove the device_detect block. The synthetic top-level
// (bare imported fragment) is skipped.
func detectUnusedDeviceDetect(body []cadishfile.Node, sr *SiteReport) {
	if len(sr.Addresses) == 1 && sr.Addresses[0] == "(top-level)" {
		return
	}
	var deviceDetect *cadishfile.Directive
	referenced := false
	for _, n := range body {
		d, ok := n.(*cadishfile.Directive)
		if !ok {
			continue
		}
		if d.Name == "device_detect" {
			if deviceDetect == nil {
				deviceDetect = d
			}
			continue
		}
		// Only the directives that actually EXPAND the {device} template token count as a
		// reference (F-E1): cache_key (exact token), and header/redirect values
		// (`header X-Device {device}`, `redirect ^/x$ 302 /d/{device}`). A literal
		// "{device}" in a respond body or a set_query value is emitted verbatim / via a
		// Device-less env — it never resolves — so it must NOT suppress the warning.
		if d.Name != "cache_key" && d.Name != "header" && d.Name != "redirect" {
			continue
		}
		for _, a := range d.Args {
			if strings.Contains(a.Raw, "{device}") {
				referenced = true
			}
		}
	}
	if deviceDetect == nil || referenced {
		return
	}
	sr.add(SevWarning, deviceDetect.Pos, "unused-device-detect",
		"device_detect is configured but the {device} token is referenced nowhere — not in a cache_key recipe nor any header/redirect value — so the device classifier is computed for nothing. Reference {device} (e.g. `cache_key host path {device}` or `header X-Device-Class {device}`), or remove the `device_detect` block")
}

// phaseBoundaryDirectives are the directives that move a site body PAST the
// request/cache-key phase (mirrors pipeline.Compile's pastKey set). A `header`
// directive BEFORE any of these is REQUEST-phase (forwarded to origin); after, it is
// RESPONSE-phase (applied at delivery).
var phaseBoundaryDirectives = map[string]bool{
	"cache_key": true, "cache_ttl": true, "storage": true,
	"strip_cookies": true, "cors": true, "replace": true, "encode": true,
}

// detectForwardedClassTokenUnkeyed warns when a {device} or {geo*} token is reflected
// in a REQUEST-phase header (a `header` directive BEFORE the cache-key phase boundary,
// so it is forwarded to origin) while the cache key does NOT vary on that token.
// Forwarding the resolved class to origin lets the origin vary content the cache key
// does not segment on → a cross-device / cross-region cache leak. cadish renders such
// an unkeyed forwarded token EMPTY at runtime (fail-safe — see
// pipeline.UsesDeviceClassification / computeUsesGeo), so this warning explains why the
// header is empty and how to forward it safely. F-A1.
func detectForwardedClassTokenUnkeyed(body []cadishfile.Node, sr *SiteReport) {
	if len(sr.Addresses) == 1 && sr.Addresses[0] == "(top-level)" {
		return
	}
	keyed := map[string]bool{}
	for _, n := range body {
		if d, ok := n.(*cadishfile.Directive); ok && d.Name == "cache_key" {
			for _, a := range d.Args {
				keyed[a.Raw] = true
			}
		}
	}
	tokens := []string{"{device}", "{geo}", "{geo.continent}", "{geo.region}"}
	pastKey := false
	for _, n := range body {
		d, ok := n.(*cadishfile.Directive)
		if !ok {
			continue
		}
		if d.Name == "header" && !pastKey {
			for _, tok := range tokens {
				if keyed[tok] {
					continue
				}
				for _, a := range d.Args {
					if strings.Contains(a.Raw, tok) {
						sr.add(SevWarning, d.Pos, "class-token-forwarded-unkeyed",
							"a request-phase `header` forwards %s to origin but the cache_key does not vary on it — the origin could return %s-specific content cached under a %s-independent key (cross-class cache leak), so cadish sends %s EMPTY (fail-safe). Add %s to a `cache_key` recipe to forward it safely, or place the `header` AFTER `cache_key` if it is a response header for the client",
							tok, tok, tok, tok, tok)
						break
					}
				}
			}
		}
		if phaseBoundaryDirectives[d.Name] {
			pastKey = true
		}
	}
}

// detectUnboundedKeyTokens warns when a cache_key varies on an UNBOUNDED input —
// a raw request header (`header:NAME`), the whole `query` string, or the per-user
// {sticky} value — which fragments the cache (one entry per distinct value). The
// fix is the flip side of the bounded-normalizer note: bucket the value with a
// `normalize { … }` (or {device}/{geo}) and key on the bounded token. The
// resource-identity tokens (url/host/path/method) and bounded normalizers are
// not flagged.
func detectUnboundedKeyTokens(body []cadishfile.Node, sr *SiteReport) {
	for _, n := range body {
		d, ok := n.(*cadishfile.Directive)
		if !ok || d.Name != "cache_key" {
			continue
		}
		for _, a := range d.Args {
			switch {
			case strings.HasPrefix(a.Raw, "header:"):
				sr.add(SevWarning, a.Pos, "unbounded-key-token",
					"cache_key %s keys on a raw header (unbounded cardinality → cache fragmentation); bucket it with `normalize NAME { from header %s; map … }` and key on {NAME}",
					a.Raw, strings.TrimPrefix(a.Raw, "header:"))
			case a.Raw == "query":
				sr.add(SevWarning, a.Pos, "unbounded-key-token",
					"cache_key query keys on the full query string (unbounded cardinality); if only a few params matter, bucket them with a `normalize NAME { from query PARAM; map … }` token")
			case a.Raw == "{sticky}":
				sr.add(SevWarning, a.Pos, "unbounded-key-token",
					"cache_key {sticky} keys per-user (unbounded cardinality); use a bounded {device}/{geo}/normalize token unless per-user caching is intended")
			case strings.HasPrefix(a.Raw, "cookie:"):
				sr.add(SevWarning, a.Pos, "unbounded-key-token",
					"cache_key %s keys per-user on a cookie value (unbounded cardinality → one entry per session); this is the intended, leak-proof way to cache credentialed requests — expect a low hit rate and confirm it is the session/identity cookie",
					a.Raw)
			}
		}
	}
}

// detectCookieAllowUnkeyed warns when a `cookie_allow NAME…` admits a request cookie that
// the cache_key does NOT vary on (no `cookie:NAME` token, and no whole-`header:Cookie`
// token). An allow-listed cookie is the one class of cookie that is NOT stripped — it is
// forwarded to the origin, so it CAN personalize the response. The runtime is SAFE either
// way (a kept-but-unkeyed cookie forces a credential bypass — never cached cross-user; see
// BypassForCredentials), so this is not a leak — it is a CACHE-EFFECTIVENESS warning: those
// requests silently never cache. It mirrors detectUnboundedKeyTokens: surface the gap so the
// operator either KEYS the cookie (`cache_key … cookie:NAME`, to actually cache it) or DROPS
// it from cookie_allow (to strip it) instead of unknowingly bypassing every such request.
//
// A whole-`header:Cookie` key covers every cookie, so it silences all of them. A glob allow
// (`NAME*`) can only be covered by `header:Cookie` (a `cookie:NAME` token is exact), so it
// warns whenever the whole header is not keyed. It is a WARNING (advisory): an allow-listed
// cookie the origin genuinely ignores is safe to leave unkeyed, and only the operator knows.
//
// Coverage is judged PER RECIPE (scoped `cache_key @sel …`): a cookie is safely covered only
// when EVERY cache_key recipe covers it. A cookie keyed by one recipe but omitted by another
// (e.g. `cache_key @ssr … cookie:lang` + a `default` recipe without it) is still uncovered for
// the requests the other recipe serves — so it warns. With no `cache_key` at all the default
// key (method host path) covers no cookie, so every allow-listed cookie warns.
func detectCookieAllowUnkeyed(body []cadishfile.Node, sr *SiteReport) {
	type recipe struct {
		cookies map[string]bool // cookie:NAME tokens (RFC 6265: case-sensitive)
		whole   bool            // header:Cookie keys the entire Cookie header
		derives map[string]bool // cookies covered by a derives_from classify token in THIS recipe
	}
	derivesByToken := classifyDerivesFrom(body) // {ageverify} -> [verified-prod userType]
	var allows []*cadishfile.Directive
	var recipes []recipe
	for _, n := range body {
		d, ok := n.(*cadishfile.Directive)
		if !ok {
			continue
		}
		switch d.Name {
		case "cookie_allow":
			allows = append(allows, d)
		case "cache_key":
			r := recipe{cookies: map[string]bool{}, derives: map[string]bool{}}
			for _, a := range d.Args {
				if strings.HasPrefix(a.Raw, "cookie:") {
					r.cookies[strings.TrimPrefix(a.Raw, "cookie:")] = true
				} else if strings.HasPrefix(a.Raw, "header:") && strings.EqualFold(strings.TrimPrefix(a.Raw, "header:"), "Cookie") {
					r.whole = true
				} else if tok, ok := classifyTokenNameOf(a.Raw); ok {
					// A {TOKEN} key token with a derives_from axis covers its declared cookies in
					// THIS recipe: cadish auto-strips them before origin, so they neither
					// personalize the reply nor bypass — the COOKIE-NORM coverage.
					for _, c := range derivesByToken[tok] {
						r.derives[c] = true
					}
				}
			}
			recipes = append(recipes, r)
		}
	}
	if len(allows) == 0 {
		return
	}
	// covered reports whether EVERY recipe isolates this cookie — by a cookie:NAME token, a
	// whole header:Cookie, or a `derives_from` axis that names it (auto-stripped). A glob
	// name can only be covered by a whole-header key. No recipe ⇒ the default key covers nothing.
	covered := func(name string) bool {
		if len(recipes) == 0 {
			return false
		}
		isGlob := strings.Contains(name, "*")
		for _, r := range recipes {
			if r.whole {
				continue
			}
			if isGlob {
				return false // a glob allow is only coverable by the whole header
			}
			if r.cookies[name] || r.derives[name] {
				continue
			}
			return false
		}
		return true
	}
	for _, d := range allows {
		for _, a := range d.Args {
			name := a.Raw
			if name == "" || covered(name) {
				continue
			}
			sr.add(SevWarning, a.Pos, "cookie-allow-unkeyed",
				"cookie_allow %q is forwarded to the origin but the cache_key does not vary on it, so requests carrying cookie %q BYPASS the cache (never cached — the safe default, no cross-user leak). To actually cache them, add `cookie:%s` to the cache_key (one entry per value) or `header:Cookie` (key every cookie); or drop %q from cookie_allow so it is stripped. Allowlist only cookies you key (or that you accept never caching).",
				name, name, name, name)
		}
	}
}

// detectCacheCredentialed surfaces the origin-trust posture of every `cache_credentialed
// @scope` (D101) — like the `cache_unsafe` warning — and flags the obvious misconfiguration
// where the scope can NEVER store. cache_credentialed makes caching ORIGIN-AUTHORITATIVE for
// the matching credentialed requests: cross-user confidentiality then rests on the ORIGIN
// emitting the cache signal (the in-scope `cache_ttl` positive TTL, e.g. `from_header
// X-Cache-Ttl`) ONLY on genuinely shareable bodies. cadish backstops this fail-closed (the
// positive signal is the SOLE storage gate — absence ⇒ not stored; and the signal STRIPS
// Set-Cookie before store, so the shared object never carries a per-user cookie), but a
// misbehaving origin that stamps the signal on a per-user body would share that body.
//
// No-op guard: storage in a cache_credentialed scope happens ONLY on a positive in-scope
// cache_ttl signal. If the site declares NO positive-store `cache_ttl` rule at all (only
// `hit_for_miss`, or none), the scope can NEVER store — every matching request still reaches
// origin every time, so the directive is a no-op (it only disabled the credential bypass).
func detectCacheCredentialed(body []cadishfile.Node, sr *SiteReport) {
	var creds []*cadishfile.Directive
	positiveTTL := false
	for _, n := range body {
		d, ok := n.(*cadishfile.Directive)
		if !ok {
			continue
		}
		switch d.Name {
		case "cache_credentialed":
			creds = append(creds, d)
		case "cache_ttl":
			// A positive STORE rule names `ttl` or `from_header` (a `hit_for_miss` rule is a
			// non-store decision and never makes a cache_credentialed scope store).
			for _, a := range d.Args {
				if a.Raw == "ttl" || a.Raw == "from_header" {
					positiveTTL = true
					break
				}
			}
		}
	}
	for _, d := range creds {
		sr.add(SevWarning, d.Pos, "cache-credentialed-origin-trust",
			"cache_credentialed makes caching ORIGIN-AUTHORITATIVE for the matching credentialed requests: it skips the credential bypass and stores the response under the SHARED key on a positive in-scope cache_ttl signal (e.g. `from_header X-Cache-Ttl`), which strips Set-Cookie before store (matching the custom VCL). Cross-user confidentiality then rests on the ORIGIN emitting that signal ONLY on shareable bodies — like cache_unsafe, this trusts the origin. cadish backstops it fail-closed (the positive signal is the sole storage gate, so no signal ⇒ not stored, and the stored object never carries a per-user Set-Cookie), but verify the origin never stamps the cache signal on a per-user body.")
		if !positiveTTL {
			sr.add(SevWarning, d.Pos, "cache-credentialed-noop",
				"cache_credentialed can NEVER store here: the site declares no positive-store `cache_ttl` rule (a `ttl …` or `from_header …` rule), so no response ever carries the in-scope positive signal storage requires. Every matching request still reaches origin on every request — the directive only disabled the credential bypass. Add a `cache_ttl @scope from_header X-Cache-Ttl` (or `ttl …`) rule so shareable responses are cached.")
		}
	}
}

// classifyTokenNameOf returns NAME from a `{NAME}` cache_key placeholder, ok=false
// otherwise. Mirrors pipeline.classifyTokenName for the check's AST walk.
func classifyTokenNameOf(raw string) (string, bool) {
	if strings.HasPrefix(raw, "{") && strings.HasSuffix(raw, "}") && len(raw) > 2 {
		name := raw[1 : len(raw)-1]
		if name != "" && !strings.ContainsAny(name, "{}") {
			return name, true
		}
	}
	return "", false
}

// derivesFromCookieNames returns the cookie names a `derives_from cookie NAME… [forward|
// keep]` row declares and whether the row is forward-mode — mirroring the pipeline's
// compileDerivesFrom grammar so the check's AST walk agrees with the runtime. The leading
// `cookie` source keyword is skipped; a trailing `forward`/`keep` modifier (recognized only
// when a name precedes it) is consumed, not treated as a cookie name.
func derivesFromCookieNames(bd *cadishfile.Directive) (names []string, forward bool) {
	if len(bd.Args) < 2 || bd.Args[0].Raw != "cookie" {
		return nil, false
	}
	rest := bd.Args[1:]
	if len(rest) >= 2 {
		if last := rest[len(rest)-1].Raw; last == "forward" || last == "keep" {
			forward = true
			rest = rest[:len(rest)-1]
		}
	}
	for _, a := range rest {
		if a.Raw != "" {
			names = append(names, a.Raw)
		}
	}
	return names, forward
}

// classifyDerivesFrom walks the site body and returns, for each classify token, the
// request cookies it declares via `derives_from cookie NAME… [forward|keep]` (BOTH strip
// and forward cookies — each is covered by {TOKEN} in a recipe). Tokens without a
// derives_from row are absent. Used by the cookie_allow coverage check and the
// derives-from-not-stripped warning.
func classifyDerivesFrom(body []cadishfile.Node) map[string][]string {
	out := map[string][]string{}
	for _, n := range body {
		d, ok := n.(*cadishfile.Directive)
		if !ok || d.Name != "classify" || len(d.Args) != 1 {
			continue
		}
		tok, ok := classifyTokenNameOf(d.Args[0].Raw)
		if !ok {
			continue
		}
		for _, bn := range d.Block {
			bd, ok := bn.(*cadishfile.Directive)
			if !ok || bd.Name != "derives_from" {
				continue
			}
			names, _ := derivesFromCookieNames(bd)
			out[tok] = append(out[tok], names...)
		}
	}
	return out
}

// classifyForwardCookies walks the site body and returns, for each classify token, only the
// cookies declared with the `forward`/`keep` modifier (`derives_from cookie NAME… forward`).
// These are forwarded to origin under the collapsed key — the loud-opt-in case
// (cookie-forward-uncollapsed). Tokens with no forward row are absent.
func classifyForwardCookies(body []cadishfile.Node) map[string][]string {
	out := map[string][]string{}
	for _, n := range body {
		d, ok := n.(*cadishfile.Directive)
		if !ok || d.Name != "classify" || len(d.Args) != 1 {
			continue
		}
		tok, ok := classifyTokenNameOf(d.Args[0].Raw)
		if !ok {
			continue
		}
		for _, bn := range d.Block {
			bd, ok := bn.(*cadishfile.Directive)
			if !ok || bd.Name != "derives_from" {
				continue
			}
			if names, forward := derivesFromCookieNames(bd); forward {
				out[tok] = append(out[tok], names...)
			}
		}
	}
	return out
}

// detectDerivesFromNotStripped warns when a classify token declares `derives_from
// cookie NAME…` but the token appears in NO cache_key recipe. The derive→strip is
// GATED on the token being in the selected recipe; a token that is never keyed never
// strips its declared cookies, so those cookies are read but still FORWARDED to the
// origin — defeating the point and risking per-user personalization on a shared key
// (the same footgun cookie-allow-unkeyed flags, surfaced at the derives_from site). The
// fix is to add the token to a cache_key recipe (so it keys + strips) or drop the
// derives_from row.
func detectDerivesFromNotStripped(body []cadishfile.Node, sr *SiteReport) {
	derivesByToken := classifyDerivesFrom(body)
	if len(derivesByToken) == 0 {
		return
	}
	// Collect every classify token used in a cache_key recipe.
	inRecipe := map[string]bool{}
	for _, n := range body {
		d, ok := n.(*cadishfile.Directive)
		if !ok || d.Name != "cache_key" {
			continue
		}
		for _, a := range d.Args {
			if tok, ok := classifyTokenNameOf(a.Raw); ok {
				inRecipe[tok] = true
			}
		}
	}
	// Re-walk the classify directives to attach the warning to the derives_from row's Pos.
	for _, n := range body {
		d, ok := n.(*cadishfile.Directive)
		if !ok || d.Name != "classify" || len(d.Args) != 1 {
			continue
		}
		tok, ok := classifyTokenNameOf(d.Args[0].Raw)
		if !ok || inRecipe[tok] || len(derivesByToken[tok]) == 0 {
			continue
		}
		for _, bn := range d.Block {
			bd, ok := bn.(*cadishfile.Directive)
			if !ok || bd.Name != "derives_from" {
				continue
			}
			sr.add(SevWarning, bd.Pos, "derives-from-not-stripped",
				"classify {%s} declares `derives_from` but {%s} is not used in any cache_key recipe, so its cookies are read but NEVER stripped — they are forwarded to the origin and can personalize the shared response. Add {%s} to a `cache_key` recipe (so cadish keys the normalized axis and strips the raw cookies), or drop the `derives_from` row.",
				tok, tok, tok)
		}
	}
}

// detectCookieForwardUncollapsed warns when a classify token declares `derives_from cookie
// NAME… forward` (alias `keep`) AND the token IS used in a cache_key recipe. In forward mode
// the named cookie is FORWARDED to the origin unchanged while the cache key collapses to the
// normalized {TOKEN} axis — so the operator is asserting the cookie's ONLY cache-relevant
// effect is that axis. That is a deliberate, safe-when-true relaxation of the strip default
// (RUN-26-JUN §A1 ADDENDUM), but it must never be silent: a backend that personalizes on the
// cookie along a dimension {TOKEN} does not capture would serve a per-user body under the
// shared key. It is a WARNING (a loud opt-in), modeled on detectInsecureOriginTLS, attached
// to the `derives_from … forward` row. A forward token that is NOT in any recipe is the
// different (uncovered) footgun detectDerivesFromNotStripped already flags, so skip it here.
func detectCookieForwardUncollapsed(body []cadishfile.Node, sr *SiteReport) {
	forwardByToken := classifyForwardCookies(body)
	if len(forwardByToken) == 0 {
		return
	}
	inRecipe := map[string]bool{}
	for _, n := range body {
		d, ok := n.(*cadishfile.Directive)
		if !ok || d.Name != "cache_key" {
			continue
		}
		for _, a := range d.Args {
			if tok, ok := classifyTokenNameOf(a.Raw); ok {
				inRecipe[tok] = true
			}
		}
	}
	for _, n := range body {
		d, ok := n.(*cadishfile.Directive)
		if !ok || d.Name != "classify" || len(d.Args) != 1 {
			continue
		}
		tok, ok := classifyTokenNameOf(d.Args[0].Raw)
		if !ok || !inRecipe[tok] || len(forwardByToken[tok]) == 0 {
			continue
		}
		for _, bn := range d.Block {
			bd, ok := bn.(*cadishfile.Directive)
			if !ok || bd.Name != "derives_from" {
				continue
			}
			names, forward := derivesFromCookieNames(bd)
			if !forward {
				continue
			}
			for _, name := range names {
				sr.add(SevWarning, bd.Pos, "cookie-forward-uncollapsed",
					"cookie %q is forwarded to origin under a collapsed key — you are asserting its only cache-relevant effect is {%s}. If the origin personalizes on %q along a dimension {%s} does not capture, a per-user body would be served under the shared key. Use bare `derives_from cookie %s` (the safe default: strip it) unless the backend genuinely reads the raw cookie.",
					name, tok, name, tok, name)
			}
		}
	}
}
