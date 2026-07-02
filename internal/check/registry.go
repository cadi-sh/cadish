package check

import (
	"net/netip"

	"github.com/cadi-sh/cadish/internal/cadishfile"
)

// siteRuleCtx bundles everything a site-level detector can need. analyzeSite builds it
// ONCE (matcher-definition map, baseDir, sandbox flag) and hands the same value to every
// registered rule, so a detector never re-derives shared state.
type siteRuleCtx struct {
	body    []cadishfile.Node
	defs    map[string]*cadishfile.MatcherDef
	sr      *SiteReport
	baseDir string
	sandbox bool
	// trustProxyAll is the UNION of every site's trust_proxy CIDRs (standalone
	// `trust_proxy …` + `geo { trust_proxy … }`), precomputed once per file. A
	// cross-site view is needed because the cluster peer-listener trust check
	// (detectClusterPeerWithoutTrustProxy) asks whether ANY site trusts the peer
	// network, not just the site the cluster block sits in.
	trustProxyAll []netip.Prefix
}

// siteRule is one registered config-footgun detector: a stable name (matched to its
// detectXxx source function by the meta-guard, TestEverySiteDetectorRegistered) and a
// run closure that invokes the detector against the shared context.
type siteRule struct {
	name string
	run  func(siteRuleCtx)
}

// siteRules is THE registry of site-level detectors. analyzeSite iterates this slice
// instead of hand-calling each detector inline, so the omission class — a detector that
// is written and unit-tested but never WIRED, therefore silently never runs in
// production — is made impossible: TestEverySiteDetectorRegistered fails the build for
// any `detectXxx(… *SiteReport)` that is neither listed here nor in the documented
// helper allow-list.
//
// ORDER IS PART OF THE CONTRACT: analyzeSite runs these in slice order and diagnostics
// are appended in that order, so this list preserves the exact original call sequence.
// Do not reorder without re-baselining the check tests (they are the spec).
var siteRules = []siteRule{
	{"dead-rules", func(c siteRuleCtx) { detectDeadRules(c.body, c.defs, c.sr) }},
	{"sni-without-https", func(c siteRuleCtx) { detectSNIWithoutHTTPS(c.body, c.sr) }},
	{"insecure-origin-tls", func(c siteRuleCtx) { detectInsecureOriginTLS(c.body, c.sr) }},
	{"geo-unconfigured", func(c siteRuleCtx) { detectGeoUnconfigured(c.body, c.sr, c.baseDir, c.sandbox) }},
	{"ip-acl-without-trust-proxy", func(c siteRuleCtx) { detectIPACLWithoutTrustProxy(c.body, c.defs, c.sr) }},
	{"unbounded-key-tokens", func(c siteRuleCtx) { detectUnboundedKeyTokens(c.body, c.sr) }},
	{"upstream-healthy-non-pool", func(c siteRuleCtx) { detectUpstreamHealthyNonPool(c.body, c.sr) }},
	{"default-key-omits-query", func(c siteRuleCtx) { detectDefaultKeyOmitsQuery(c.body, c.sr) }},
	{"cookie-allow-unkeyed", func(c siteRuleCtx) { detectCookieAllowUnkeyed(c.body, c.sr) }},
	{"derives-from-not-stripped", func(c siteRuleCtx) { detectDerivesFromNotStripped(c.body, c.sr) }},
	{"cookie-forward-uncollapsed", func(c siteRuleCtx) { detectCookieForwardUncollapsed(c.body, c.sr) }},
	{"cache-credentialed", func(c siteRuleCtx) { detectCacheCredentialed(c.body, c.sr) }},
	{"unused-normalize-token", func(c siteRuleCtx) { detectUnusedNormalizeToken(c.body, c.sr) }},
	{"unused-device-detect", func(c siteRuleCtx) { detectUnusedDeviceDetect(c.body, c.sr) }},
	{"forwarded-class-token-unkeyed", func(c siteRuleCtx) { detectForwardedClassTokenUnkeyed(c.body, c.sr) }},
	{"cluster-peer-untrusted", func(c siteRuleCtx) { detectClusterPeerWithoutTrustProxy(c.body, c.sr, c.trustProxyAll) }},
}

// siteRuleHelpers lists the detectXxx functions that take a *SiteReport but are NOT
// top-level registry entries: they are sub-detectors invoked BY a registered rule (all
// three are called from detectDeadRules). The meta-guard consults this allow-list so a
// genuine helper does not trip the "unregistered detector" gate — but the default for
// any new detectXxx is to FAIL unless it is either registered above or consciously added
// here, which is exactly what keeps the omission class closed.
var siteRuleHelpers = map[string]bool{
	"detectKeyDead":      true,
	"detectSelectorDead": true,
	"detectPassDead":     true,
}

// directiveValidators maps a BLOCK directive name to its value validator. validateValues
// dispatches through this map instead of a hand-written `switch d.Name`, so a
// validateXxxBlock written but not wired is caught by the meta-guard
// (TestEveryBlockValidatorRegistered) rather than silently never running. The signature
// carries baseDir/sandbox so a validator that needs the filesystem (geo) fits the same
// registry shape; validators that don't simply ignore them.
var directiveValidators = map[string]func(d *cadishfile.Directive, rep *Report, baseDir string, sandbox bool){
	"cache":    func(d *cadishfile.Directive, rep *Report, _ string, _ bool) { validateCacheBlock(d, rep) },
	"admin":    func(d *cadishfile.Directive, rep *Report, _ string, _ bool) { validateAdminBlock(d, rep) },
	"upstream": func(d *cadishfile.Directive, rep *Report, _ string, _ bool) { validateUpstreamBlock(d, rep) },
	"cluster":  func(d *cadishfile.Directive, rep *Report, _ string, _ bool) { validateUpstreamBlock(d, rep) },
	// geo reads a MaxMind DB off disk, so it is skipped in the sandbox (no filesystem).
	"geo": func(d *cadishfile.Directive, rep *Report, baseDir string, sandbox bool) {
		if !sandbox {
			validateGeoBlock(d, rep, baseDir)
		}
	},
}
