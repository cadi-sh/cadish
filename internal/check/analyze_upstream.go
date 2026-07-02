package check

import (
	"path/filepath"
	"strings"

	"github.com/cadi-sh/cadish/internal/cadishfile"
	"github.com/cadi-sh/cadish/internal/config"
	"github.com/cadi-sh/cadish/internal/geo"
)

// This file holds the upstream / geo / security site detectors — upstream_healthy on a
// non-pool, geo-unconfigured, and ip-ACL-without-trust-proxy — plus their helpers. Split
// out of analyze.go (CAD-58); pure code move, no logic change.

// detectUpstreamHealthyNonPool warns when an `upstream_healthy NAME` matcher
// references an upstream that does NOT build as an lb pool — a trivial single-backend
// `upstream NAME { to … }` (httporigin), or an S3 (`bucket`)/CloudFront (`sign`)
// origin. Such an origin has no health FSM, so the matcher cannot actively track it:
// at runtime cadish resolves it "assumed healthy" (it exists and is being served).
// That is the SAFE direction — but it was previously resolved DOWN (R03), making a
// single-backend health probe (`respond @probe @live 200 / respond @probe 503`) answer
// 503 forever and inviting an L4/DNS-LB to eject a healthy node. The warning tells the
// operator the matcher can never report this backend DOWN: add a `health { … }` block
// (which turns it into a real probed pool) to track it, or expect the term to always
// match. An UNDECLARED name is a separate hard compile-error
// (pipeline.validateUpstreamHealthy), not warned here. Pool membership is judged by
// config.UpstreamCarriesPoolHealth — the same dispatch run uses — so check and run agree.
func detectUpstreamHealthyNonPool(body []cadishfile.Node, sr *SiteReport) {
	blocks := map[string]*cadishfile.Directive{} // declared upstream/cluster by name
	for _, n := range body {
		d, ok := n.(*cadishfile.Directive)
		if !ok || (d.Name != "upstream" && d.Name != "cluster") || len(d.Args) < 1 {
			continue
		}
		blocks[d.Args[0].Raw] = d
	}
	if len(blocks) == 0 {
		return
	}
	seen := map[string]bool{} // de-dupe so one referenced name warns once per position
	warnName := func(name string, pos cadishfile.Pos) {
		d := blocks[name]
		if d == nil || config.UpstreamCarriesPoolHealth(d) {
			return
		}
		key := name + "@" + pos.String()
		if seen[key] {
			return
		}
		seen[key] = true
		sr.add(SevWarning, pos, "upstream-healthy-non-pool",
			"upstream_healthy references %q, which builds as a single static backend (or an s3/sign origin), not a load-balancer pool — it has no active health probe, so the matcher always reports it healthy and can never detect it down. Add a `health { … }` block to upstream %q (which makes it a real pool) to actively probe it, or expect this term to always match",
			name, name)
	}
	for _, n := range body {
		if m, ok := n.(*cadishfile.MatcherDef); ok && m.Type == "upstream_healthy" {
			for _, a := range m.Args {
				warnName(a.Raw, m.Pos)
			}
		}
	}
	for _, n := range body {
		d, ok := n.(*cadishfile.Directive)
		if !ok {
			continue
		}
		for _, in := range directiveUsages(d).inlines {
			if in.typ != "upstream_healthy" {
				continue
			}
			for _, a := range in.args {
				warnName(a.Raw, in.pos)
			}
		}
	}
}

// upstreamNameOf returns an upstream/cluster directive's declared name, or "?".
func upstreamNameOf(d *cadishfile.Directive) string {
	if len(d.Args) >= 1 {
		return d.Args[0].Raw
	}
	return "?"
}

// detectGeoUnconfigured warns when a site varies on a geo granularity but the geo
// source it needs is unconfigured — the token would silently key on "" (no
// variation), a likely misconfiguration. Two cases:
//
//   - any geo token ({geo}/{geo.continent}/{geo.region}) with NO `geo { … }` block:
//     no country is resolved, so every granularity keys on "".
//   - {geo.region} used with a geo block that has NO `region_header`: the region
//     comes from an upstream CDN header (no GeoIP DB), so without one it keys on "".
//
// (Unlike {device}, geo has no built-in default source. Continent is derived in-tree
// from the country, so it needs only the country source, not a separate header.)
//
// A `source maxmind` CITY edition supplies {geo.region} directly (subdivisions), so it
// satisfies the region requirement WITHOUT a region_header (D56). A maxmind COUNTRY
// edition has no subdivisions, so it still needs a region_header — the region warning
// fires for it. The edition is sniffed from the DB metadata (D40 reuse).
func detectGeoUnconfigured(body []cadishfile.Node, sr *SiteReport, baseDir string, sandbox bool) {
	usesGeo, usesRegion, hasGeo, hasRegionHeader := false, false, false, false
	maxmindProvidesRegion := false
	var keyPos, regionPos cadishfile.Pos
	for _, n := range body {
		d, ok := n.(*cadishfile.Directive)
		if !ok {
			continue
		}
		switch d.Name {
		case "geo":
			hasGeo = true
			for _, bn := range d.Block {
				bd, ok := bn.(*cadishfile.Directive)
				if !ok {
					continue
				}
				if bd.Name == "region_header" {
					hasRegionHeader = true
				}
				// In sandbox mode, skip the filesystem probe entirely — we cannot
				// know the edition without reading the file, but that is acceptable
				// (the region warning may fire spuriously; no file is read).
				if !sandbox && bd.Name == "source" && len(bd.Args) >= 2 && bd.Args[0].Raw == "maxmind" && maxmindCityEdition(bd.Args[1].Raw, baseDir) {
					maxmindProvidesRegion = true
				}
			}
		case "cache_key":
			for _, a := range d.Args {
				switch a.Raw {
				case "{geo}", "{geo.continent}", "{geo.region}":
					usesGeo = true
					keyPos = d.Pos
				}
				if a.Raw == "{geo.region}" {
					usesRegion = true
					regionPos = d.Pos
				}
			}
		case "header", "redirect":
			// F-E2: a {geo*} token reflected in a header value or redirect target also
			// needs a geo source — the run side resolves it (computeUsesGeo), so with no
			// source it renders empty. Mirror the device check, which counts reflection.
			for _, a := range d.Args {
				if strings.Contains(a.Raw, "{geo}") || strings.Contains(a.Raw, "{geo.continent}") || strings.Contains(a.Raw, "{geo.region}") {
					usesGeo = true
					keyPos = d.Pos
				}
				if strings.Contains(a.Raw, "{geo.region}") {
					usesRegion = true
					regionPos = d.Pos
				}
			}
		}
	}
	if usesGeo && !hasGeo {
		sr.add(SevWarning, keyPos, "geo-unconfigured",
			"a {geo*} token is used (cache_key, header, or redirect) but no `geo { … }` source is configured; it will resolve to \"\" (no variation)")
		return
	}
	if usesRegion && hasGeo && !hasRegionHeader && !maxmindProvidesRegion {
		sr.add(SevWarning, regionPos, "geo-region-unconfigured",
			"{geo.region} is used (cache_key, header, or redirect) but the `geo { … }` block supplies no region source (no `region_header NAME` and no maxmind City-edition `source`); {geo.region} will resolve to \"\" (region needs an upstream geo header or a MaxMind City database)")
	}
}

// maxmindCityEdition reports whether the .mmdb at path (relative to baseDir) is a City
// edition — i.e. carries subdivisions, so it supplies {geo.region}. It opens the DB and
// reads its metadata database type cheaply; a missing/corrupt DB returns false (the
// path error is reported by validateGeoBlock, so this just declines to suppress the
// region warning).
func maxmindCityEdition(rel, baseDir string) bool {
	if rel == "" {
		return false
	}
	path := rel
	if !filepath.IsAbs(path) {
		path = filepath.Join(baseDir, path)
	}
	return geo.MaxMindHasRegion(path)
}

// detectIPACLWithoutTrustProxy warns when a site has an `ip`-based `allow`/`deny`/
// `block` security rule but configures NO trusted-proxy set (neither a standalone
// `trust_proxy …` nor a `geo { trust_proxy … }` block). This is a SILENT no-op
// hazard: behind a proxy/LB the `ip` matcher resolves the REAL client only when the
// socket peer is a trusted proxy — with no trust_proxy it instead matches the
// proxy's own IP, so a `deny @badips` never fires and an `allow @office` misbehaves.
// The security control fails useless with no operator signal.
//
// It is a WARNING, not an error: when cadish IS the edge with direct client
// connections (no proxy in front), the peer IS the client and the ACL is correct.
// The fix is to declare the fronting proxy/LB/CDN CIDRs via `trust_proxy …`.
func detectIPACLWithoutTrustProxy(body []cadishfile.Node, defs map[string]*cadishfile.MatcherDef, sr *SiteReport) {
	hasTrustProxy := false
	for _, n := range body {
		d, ok := n.(*cadishfile.Directive)
		if !ok {
			continue
		}
		switch d.Name {
		case "trust_proxy":
			hasTrustProxy = true
		case "geo":
			for _, bn := range d.Block {
				if bd, ok := bn.(*cadishfile.Directive); ok && bd.Name == "trust_proxy" {
					hasTrustProxy = true
				}
			}
		}
	}
	if hasTrustProxy {
		return
	}

	// Find the first ip-based security rule (named ref to an `ip` matcher, or an
	// inline `deny ip …`) and warn at its position.
	for _, n := range body {
		d, ok := n.(*cadishfile.Directive)
		if !ok {
			continue
		}
		switch d.Name {
		case "allow", "deny", "block":
		case "rate_limit":
			// `rate_limit … key ip` (explicit or default) keys the bucket on the
			// resolved client IP — the SAME trusted-proxy dependence: without trust_proxy,
			// behind a proxy/LB every client shares the proxy's IP bucket, so one IP's
			// limit throttles ALL clients (or the limit never bites per-client). Warn too.
			if rateLimitKeysOnIP(d.Args) {
				sr.add(SevWarning, d.Pos, "ip-acl-without-trust-proxy",
					"rate_limit keys on the client IP (`key ip`) but the site declares no `trust_proxy` (and no `geo { trust_proxy … }`); behind a proxy/LB it buckets the PROXY's IP, not the real client — every client shares one bucket. Declare the fronting CIDRs with `trust_proxy …` (omit only when cadish is the edge with direct client connections)")
				return
			}
			continue
		default:
			continue
		}
		u := directiveUsages(d)
		usesIP := false
		for _, in := range u.inlines {
			if in.typ == "ip" {
				usesIP = true
			}
		}
		for _, ref := range u.refs {
			if m := defs[ref.name]; m != nil && m.Type == "ip" {
				usesIP = true
			}
		}
		if !usesIP {
			continue
		}
		sr.add(SevWarning, d.Pos, "ip-acl-without-trust-proxy",
			"%s uses an `ip` ACL but the site declares no `trust_proxy` (and no `geo { trust_proxy … }`); behind a proxy/LB the `ip` matcher will match the PROXY's IP, not the real client — the rule silently no-ops. Declare the fronting CIDRs with `trust_proxy …` (omit only when cadish is the edge with direct client connections)",
			d.Name)
		return
	}
}

// rateLimitKeysOnIP reports whether a rate_limit directive keys its bucket on the
// client IP — i.e. `key ip`, or no `key …` at all (ip is the default). It returns
// false only when an explicit `key global` or `key header …` is present.
func rateLimitKeysOnIP(args []cadishfile.Arg) bool {
	for i, a := range args {
		if a.Raw != "key" || i+1 >= len(args) {
			continue
		}
		switch args[i+1].Raw {
		case "global", "header":
			return false
		default: // "ip" or anything else (compile-time validated elsewhere)
			return true
		}
	}
	return true // default key is ip
}
