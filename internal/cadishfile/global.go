package cadishfile

// GlobalBlockDirectives is the AUTHORITATIVE allowlist of directive keywords that a
// consumer reads out of the leading global-options block ("{ … }" at the very top of a
// Cadishfile). Each entry corresponds to exactly ONE config-layer consumer that scans
// f.Global.Body for its own directive:
//
//	server         → config.serverConfigFromFile   (internal/config/server.go)
//	admin          → config.adminFromFile          (internal/config/admin.go)
//	access_log     → config.accessLogOffFromFile   (internal/config/admin.go)
//	strict_host    → config.strictHostFromFile     (internal/config/admin.go)
//	security       → config.securityFromFile       (internal/config/security.go)
//	proxy_protocol → config.proxyProtocolFromFile  (internal/config/proxyprotocol.go)
//
// A TOP-LEVEL directive in the global block whose keyword is NOT in this set is read by
// no consumer and is SILENTLY IGNORED at runtime — the CAD-62 trap: a production config
// carried `trust_proxy <CF ranges>` in the global block for weeks; it parsed clean,
// checked clean, and did nothing (trust_proxy is site-level only), so real-IP restoration
// behind Cloudflare never happened. `cadish check` and `cadish run` both surface such a
// directive via UnconsumedGlobalDirectives.
//
// SINGLE SOURCE OF TRUTH: when you add a new consumer of f.Global.Body, add its directive
// keyword HERE. Two guards keep it honest:
//   - a config-package test (global_consumer_guard_test.go) scans every f.Global.Body
//     consumer in internal/config and FAILS if one reads a directive missing from this map;
//   - pipeline.Compile derives its global-only site-body rejection from this map
//     (IsGlobalBlockDirective), so the "reject a global block misplaced in a site body"
//     set can never drift from the "allow it in the global block" set.
var GlobalBlockDirectives = map[string]bool{
	"server":         true,
	"admin":          true,
	"access_log":     true,
	"strict_host":    true,
	"security":       true,
	"proxy_protocol": true,
}

// IsGlobalBlockDirective reports whether name is a directive that a consumer reads from
// the leading global-options block (see GlobalBlockDirectives).
func IsGlobalBlockDirective(name string) bool { return GlobalBlockDirectives[name] }

// GlobalDirectiveIssue describes one TOP-LEVEL directive in the leading global-options
// block that no consumer reads — dead config that parses and checks clean but never
// takes effect at runtime.
type GlobalDirectiveIssue struct {
	// Name is the offending directive keyword.
	Name string
	// Pos is its source position (for a file:line:col diagnostic).
	Pos Pos
	// SiteLevel is true when Name is a KNOWN site-level directive misplaced into the
	// global block (e.g. trust_proxy, cache_ttl) — the hint then says "move it into
	// each site block". False for an unrecognized keyword (a typo / stray option).
	SiteLevel bool
}

// Message renders the operator-facing warning for the issue. A misplaced site-level
// directive gets the specific "move it into each site block" remedy (the CAD-62 case);
// an unrecognized keyword gets the generic "no consumer reads it" wording.
func (i GlobalDirectiveIssue) Message() string {
	if i.SiteLevel {
		return "`" + i.Name + "` is a site-level directive — move it into each site { … } block. " +
			"In the leading global { … } options block it is silently ignored (no global consumer reads it), " +
			"so it never takes effect."
	}
	return "`" + i.Name + "` in the leading global { … } options block is not a recognized global option " +
		"and is silently ignored (no consumer reads it). Remove it, or move it to where it applies."
}

// UnconsumedGlobalDirectives returns every TOP-LEVEL directive of the leading
// global-options block whose keyword is not in GlobalBlockDirectives — i.e. dead config
// that no consumer reads. It is the SHARED detector behind both `cadish check` (a
// warning; an error under -strict) and `cadish run` (a load-time log warning), so the
// two can never disagree (the check≡run invariant).
//
// Only TOP-LEVEL directives of the global block are inspected: the INNER directives of a
// CONSUMED block (e.g. `audit_log` inside `security { … }`, `listen`/`auth_token` inside
// `admin { … }`, `trust` inside `proxy_protocol { … }`) are that consumer's own
// vocabulary and are never flagged here. A non-directive node (a matcher def) and a bare
// `import` (a documented no-op that other passes handle) are skipped.
func UnconsumedGlobalDirectives(f *File) []GlobalDirectiveIssue {
	if f == nil || f.Global == nil {
		return nil
	}
	var out []GlobalDirectiveIssue
	for _, n := range f.Global.Body {
		d, ok := n.(*Directive)
		if !ok {
			continue
		}
		if IsGlobalBlockDirective(d.Name) || d.Name == "import" {
			continue
		}
		out = append(out, GlobalDirectiveIssue{
			Name:      d.Name,
			Pos:       d.Pos,
			SiteLevel: isSiteLevelDirective(d.Name),
		})
	}
	return out
}

// isSiteLevelDirective reports whether name is a KNOWN directive that applies inside a
// site body — a member of DefaultDirectives that is not a global-block option. Used to
// tailor the misplacement hint (a known site-level directive gets "move it into each
// site block"; an unknown keyword gets the generic hint).
func isSiteLevelDirective(name string) bool {
	if IsGlobalBlockDirective(name) {
		return false
	}
	for _, d := range DefaultDirectives {
		if d == name {
			return true
		}
	}
	return false
}
