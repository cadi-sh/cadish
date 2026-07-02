package check

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"net"
	"os"
	"path/filepath"
	"strings"

	"github.com/cadi-sh/cadish/internal/cadishfile"
	"github.com/cadi-sh/cadish/internal/tlsacme"
)

// This file holds the TLS / ACME and filesystem deploy-artifact passes (cert coverage,
// keypair loadability, config/DNS-provider sanity, ACME issuability, file existence) and
// the origin-TLS site detectors (SNI-without-HTTPS, insecure-origin-TLS). Split out of
// analyze.go (CAD-58); pure code move, no logic change.

// tlsCertCoverageWarnings is the loud defense-in-depth for SPEC-MULTILINE-ADDR
// (§4): when a site pins a STATIC `tls { cert … key … }` keypair and that cert
// file is present at check time, it warns if any of the site's DECLARED addresses
// is not covered by the certificate's SANs. The static cert source registers the
// keypair under every declared host, so a handshake reaches it — but a real client
// (e.g. Cloudflare validating the SNI) rejects a cert whose SANs omit that host,
// which is exactly how a truncated/insufficient cert produced a production 525.
// Surfacing the uncovered host turns that silent TLS mismatch into a visible
// warning. It is a WARNING, not an error: the cert is a deploy artifact and may be
// re-issued before run; absence is already covered by fileExistenceWarnings and an
// unparseable cert is left to the structural pass. Skipped in the sandbox (no fs).
func tlsCertCoverageWarnings(f *cadishfile.File, rep *Report, baseDir string) {
	for _, s := range f.Sites {
		sc, _ := tlsacme.SiteConfigFromSite(s)
		if sc.TLS.Mode != tlsacme.ModeStatic || sc.TLS.CertFile == "" {
			continue
		}
		data, ok := readMaybeRel(sc.TLS.CertFile, baseDir)
		if !ok {
			continue // absence already warned by fileExistenceWarnings
		}
		names := certDNSNames(data)
		if len(names) == 0 {
			continue // unparseable or SAN-less cert: not this pass's job
		}
		covered := make(map[string]struct{}, len(names))
		for _, n := range names {
			covered[coverageHost(n)] = struct{}{}
		}
		var missing []string
		for _, addr := range sc.Hosts {
			h := coverageHost(addr)
			if h == "" {
				continue
			}
			if _, ok := covered[h]; ok {
				continue
			}
			// A cert wildcard "*.example.com" covers "a.example.com" (one label).
			if i := strings.IndexByte(h, '.'); i > 0 {
				if _, ok := covered["*"+h[i:]]; ok {
					continue
				}
			}
			missing = append(missing, addr)
		}
		if len(missing) > 0 {
			rep.Diagnostics = append(rep.Diagnostics, newDiag(SevWarning, s.Pos, "tls-cert-uncovered-address",
				"static tls cert %q does not cover declared address(es) %s — a real SNI handshake for those hosts will fail (cert SANs: %s). Re-issue the certificate for every declared address, or move the uncovered hosts to their own site",
				sc.TLS.CertFile, strings.Join(missing, ", "), strings.Join(names, ", ")))
		}
	}
}

// tlsKeypairWarnings closes a check↔run gap the structural pre-flight leaves open:
// a static `tls { cert … key … }` site whose cert AND key files are BOTH present
// but do NOT form a valid keypair — a mismatched pair (old cert + new key mid
// rotation), or an unparseable/empty/garbage cert or key — passes `cadish check`
// (ValidateStructure never loads the keypair; the coverage pass reads only the
// cert) yet FAILS `cadish run` at startup: tlsacme.NewManager → tls.LoadX509KeyPair
// → "tls: private key does not match public key" aborts NewServer, a boot-time
// outage on a config that checked clean. When both files are readable, attempt the
// SAME load run performs and surface a failure as a WARNING (not a hard error): the
// keypair is a deploy artifact that may be re-issued before run — like the coverage
// and existence warnings — so this stays advisory but loud, with the exact error
// run would print. Absence is already handled by fileExistenceWarnings; an
// already-flagged uncovered-SAN cert can still be a valid pair, so the two passes
// are independent. Skipped in the sandbox (no filesystem).
func tlsKeypairWarnings(f *cadishfile.File, rep *Report, baseDir string) {
	for _, s := range f.Sites {
		sc, _ := tlsacme.SiteConfigFromSite(s)
		if sc.TLS.Mode != tlsacme.ModeStatic || sc.TLS.CertFile == "" || sc.TLS.KeyFile == "" {
			continue
		}
		certPEM, ok := readMaybeRel(sc.TLS.CertFile, baseDir)
		if !ok {
			continue // absence already warned by fileExistenceWarnings
		}
		keyPEM, ok := readMaybeRel(sc.TLS.KeyFile, baseDir)
		if !ok {
			continue
		}
		if _, err := tls.X509KeyPair(certPEM, keyPEM); err != nil {
			rep.Diagnostics = append(rep.Diagnostics, newDiag(SevWarning, s.Pos, "tls-keypair-invalid",
				"static tls keypair (cert %q, key %q) fails to load: %v — `cadish run` will refuse to start with this exact error. Re-pair or re-issue the certificate and key",
				sc.TLS.CertFile, sc.TLS.KeyFile, err))
		}
	}
}

// readMaybeRel reads path as written, or relative to baseDir when path is
// relative. The second return is false when neither location exists/reads.
func readMaybeRel(path, baseDir string) ([]byte, bool) {
	if path == "" {
		return nil, false
	}
	if data, err := os.ReadFile(path); err == nil {
		return data, true
	}
	if !filepath.IsAbs(path) {
		if data, err := os.ReadFile(filepath.Join(baseDir, path)); err == nil {
			return data, true
		}
	}
	return nil, false
}

// certDNSNames parses the first CERTIFICATE block in a PEM bundle and returns its
// SANs — both the DNS names AND the IP addresses (normalized via ip.String()) a TLS
// client validates the SNI/IP against (Finding 4: an IP-literal site address carried
// as a cert IP SAN must count as covered). It returns nil for a non-PEM/garbage
// input so the caller can skip rather than warn on noise.
func certDNSNames(pemData []byte) []string {
	rest := pemData
	for {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			return nil
		}
		if blk.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			return nil
		}
		names := make([]string, 0, len(cert.DNSNames)+len(cert.IPAddresses))
		names = append(names, cert.DNSNames...)
		for _, ip := range cert.IPAddresses {
			names = append(names, ip.String())
		}
		return names
	}
}

// coverageHost normalizes a declared address or cert SAN for coverage comparison:
// lower-cased, trailing dot stripped, and any trailing ":port" removed (IPv6
// literals keep their brackets). It mirrors tlsacme host normalization closely
// enough for the exact/one-label-wildcard comparison this check performs.
func coverageHost(host string) string {
	host = strings.ToLower(strings.TrimSpace(host))
	if strings.HasPrefix(host, "[") {
		if i := strings.IndexByte(host, ']'); i >= 0 {
			host = host[:i+1]
		}
	} else if i := strings.LastIndexByte(host, ':'); i >= 0 {
		host = host[:i]
	}
	return strings.TrimSuffix(host, ".")
}

// tlsConfigWarnings surfaces the soft semantic warnings tlsacme.SiteConfigFromSite
// returns — which both `cadish check` and `cadish run` previously DISCARDED — so a
// footgun in a site's `tls` configuration is no longer silent: a duplicate/conflicting
// `tls` directive whose intent is dropped (TLS-P1), an `acme` block with no contact
// email (TLS-P2), and the corrected empty-`tls {}`→`tls off` wording (TLS-P3) all now
// appear as warnings. These checks are pure (no filesystem), so they run in the
// sandbox too. Each error already carries a "file:line:col: …" prefix.
func tlsConfigWarnings(f *cadishfile.File, rep *Report) {
	for _, s := range f.Sites {
		if _, errs := tlsacme.SiteConfigFromSite(s); len(errs) > 0 {
			for _, e := range errs {
				// Each error already reads "file:line:col: …"; use the empty Pos so the
				// renderer doesn't prepend a second (site-level) position, matching how
				// addStructuralDiag surfaces a generic positioned error.
				rep.Diagnostics = append(rep.Diagnostics, newDiag(SevWarning, cadishfile.Pos{}, "tls-config", "%s", e.Error()))
			}
		}
	}
}

// tlsDNSProviderWarnings validates the ACME DNS-01 provider surface (CAD-27,
// `tls { acme …; dns_provider cloudflare {$CF_API_TOKEN} }`) and advises on wildcard
// issuance. It mirrors what tlsacme.NewManager enforces at `cadish run` startup, so a
// misconfiguration is caught at check time instead of aborting the boot:
//
//   - an unknown provider name (only "cloudflare" is supported today) is a hard ERROR;
//   - a provider with NO token ARGUMENT is a hard ERROR (a `{$CF_API_TOKEN}` placeholder
//     counts as present — check does not expand env, so an unset variable is a run-time
//     fail-closed concern, not a structural one);
//   - a `dns_provider` without `acme` is surfaced (via tlsConfigWarnings) as a soft
//     warning — DNS-01 only applies to automatic ACME issuance.
//
// It deliberately does NOT warn on a wildcard `*.example.com` ACME host that has no DNS
// provider: that is a valid, intentional, rate-limited mode (a separate on-demand
// certificate per concrete subdomain via HTTP-01/TLS-ALPN-01 — see tlsacme.issuanceLimiter
// and docs/tls.md), used by shipped examples; nagging every such site would be noise. A
// DNS provider merely UPGRADES it to a single wildcard certificate. The pass is pure (no
// filesystem), so it runs in the sandbox too.
func tlsDNSProviderWarnings(f *cadishfile.File, rep *Report) {
	for _, s := range f.Sites {
		sc, _ := tlsacme.SiteConfigFromSite(s)
		prov := sc.TLS.DNSProvider
		switch {
		case prov == "":
			// no DNS provider configured — nothing to validate
		case prov != "cloudflare":
			rep.Diagnostics = append(rep.Diagnostics, newDiag(SevError, s.Pos, "tls-dns-provider-unknown",
				"`tls { dns_provider %s }` names an unsupported DNS provider — the only supported provider is `cloudflare`. `cadish run` refuses to start with this configuration",
				prov))
		case strings.TrimSpace(sc.TLS.DNSProviderToken) == "":
			rep.Diagnostics = append(rep.Diagnostics, newDiag(SevError, s.Pos, "tls-dns-provider-no-token",
				"`tls { dns_provider %s }` has no API token — supply one via `dns_provider %s {$CF_API_TOKEN}` (the Cloudflare token needs the Zone:DNS:Edit permission). `cadish run` refuses to start without it",
				prov, prov))
		}
	}
}

// fileExistenceWarnings warns (does NOT error) when a config references a file that
// is absent at check time: a static `tls { cert … key … }` keypair (TLS-D1), a
// CloudFront `sign … key <pem>` signing key (TLS-D2), or a `geo { source cidr|maxmind
// FILE }` database. File EXISTENCE is a deploy precondition, not a config-structure
// error — configs are routinely authored on one host for a different deploy host (the
// shipped `s3-cdn` example references `/etc/cadish/keys/…`), so a hard error would
// wrongly reject a valid config. A warning still catches the common typo. A path is
// considered present if it exists as written OR relative to the config's directory.
// Skipped in the sandbox (admin playground), which performs no filesystem access.
func fileExistenceWarnings(f *cadishfile.File, rep *Report, baseDir string) {
	present := func(path string) bool {
		if path == "" {
			return true // an incomplete directive is reported by the structural pass
		}
		if _, err := os.Stat(path); err == nil {
			return true
		}
		if !filepath.IsAbs(path) {
			if _, err := os.Stat(filepath.Join(baseDir, path)); err == nil {
				return true
			}
		}
		return false
	}
	warn := func(pos cadishfile.Pos, kind, path string) {
		rep.Diagnostics = append(rep.Diagnostics, newDiag(SevWarning, pos, "file-not-found",
			"%s %q not found at check time — it must exist on the host where `cadish run` loads it", kind, path))
	}
	for _, s := range f.Sites {
		// Static TLS keypair (ModeStatic). ACME / `tls off` reference no files.
		if sc, _ := tlsacme.SiteConfigFromSite(s); sc.TLS.Mode == tlsacme.ModeStatic {
			if !present(sc.TLS.CertFile) {
				warn(s.Pos, "tls cert file", sc.TLS.CertFile)
			}
			if !present(sc.TLS.KeyFile) {
				warn(s.Pos, "tls key file", sc.TLS.KeyFile)
			}
		}
		for _, n := range s.Body {
			d, ok := n.(*cadishfile.Directive)
			if !ok || !d.HasBlock {
				continue
			}
			switch d.Name {
			case "geo":
				for _, bn := range d.Block {
					bd, ok := bn.(*cadishfile.Directive)
					if !ok || bd.Name != "source" || len(bd.Args) < 2 {
						continue
					}
					if k := bd.Args[0].Raw; (k == "cidr" || k == "maxmind") && !present(bd.Args[1].Raw) {
						warn(bd.Args[1].Pos, "geo source "+k+" file", bd.Args[1].Raw)
					}
				}
			case "upstream", "cluster":
				for _, bn := range d.Block {
					bd, ok := bn.(*cadishfile.Directive)
					if !ok {
						continue
					}
					switch bd.Name {
					case "sign":
						for i, a := range bd.Args { // sign cloudfront <kp> key <pem> [ttl D]
							if a.Raw == "key" && i+1 < len(bd.Args) && !present(bd.Args[i+1].Raw) {
								warn(bd.Args[i+1].Pos, "cloudfront signing key", bd.Args[i+1].Raw)
							}
						}
					case "ca_file": // ca_file <pem>: origin-TLS private CA bundle (deploy precondition)
						if len(bd.Args) == 1 && !present(bd.Args[0].Raw) {
							warn(bd.Args[0].Pos, "ca_file", bd.Args[0].Raw)
						}
					}
				}
			}
		}
	}
}

// reservedSpecialUseTLDs is the set of final-label TLDs a public ACME CA will never
// issue a certificate for: the RFC 6761 special-use names (localhost/test/invalid/
// example), the RFC 6762 mDNS name (local), and the ICANN-reserved private-use TLD
// (internal). A host whose final label is one of these can never complete a public
// HTTP-01 / TLS-ALPN-01 challenge.
var reservedSpecialUseTLDs = map[string]bool{
	"localhost": true, "local": true, "test": true,
	"invalid": true, "example": true, "internal": true,
}

// acmeHostIssuabilityWarnings flags a site that requests automatic certificates
// (`tls acme …`) for an address a public ACME CA can NEVER issue for — an IP literal
// (a client sends no SNI for an IP, so the on-demand issuer has no hostname to
// validate), a single-label dotless name (the CA/Browser Forum forbids internal/
// dotless names), or a reserved special-use name/TLD (localhost / .local / .localhost
// / .test / .invalid / .example / .internal). The site PARSES and CHECKS clean,
// autocert accepts the host into its issuance policy, and the failure surfaces only as
// a repeating challenge error at the FIRST TLS handshake — the site silently never
// serves working TLS, with no config-time signal. Surfacing it here turns that
// runtime-only outage into a visible, actionable warning. It is a WARNING (the cert is
// a deploy concern, and a private/split-horizon ACME CA is conceivable), but loud. The
// check is pure (no filesystem), so it runs in the sandbox too. A leading `*.` wildcard
// is stripped before the test: autocert issues per concrete subdomain on demand, so
// `*.example.com` is fine, while `*.local` (every concrete `x.local`) still cannot issue.
func acmeHostIssuabilityWarnings(f *cadishfile.File, rep *Report) {
	for _, s := range f.Sites {
		sc, _ := tlsacme.SiteConfigFromSite(s)
		if sc.TLS.Mode != tlsacme.ModeACME {
			continue
		}
		for _, addr := range sc.Hosts {
			if reason := acmeUnissuableReason(addr); reason != "" {
				rep.Diagnostics = append(rep.Diagnostics, newDiag(SevWarning, s.Pos, "acme-host-unissuable",
					"site requests automatic TLS (`tls acme`) for %q, but a public ACME CA cannot issue a certificate for it: %s. Use a static `tls { cert … key … }` keypair, set `tls off`, or give the site a public DNS name",
					addr, reason))
			}
		}
	}
}

// acmeUnissuableReason returns the reason a public ACME CA cannot issue a certificate
// for the declared address addr, or "" when addr looks publicly issuable. A leading
// `*.` wildcard is stripped first (autocert issues per concrete subdomain on demand).
// Host normalization mirrors coverageHost (lower-cased, :port stripped, [v6] unwrapped).
func acmeUnissuableReason(addr string) string {
	h := strings.TrimPrefix(coverageHost(addr), "*.")
	if h == "" {
		return ""
	}
	if net.ParseIP(strings.Trim(h, "[]")) != nil {
		return "it is an IP address (clients send no SNI for an IP, so the on-demand issuer has no hostname to validate)"
	}
	if !strings.Contains(h, ".") {
		if reservedSpecialUseTLDs[h] {
			return "`" + h + "` is a reserved special-use name with no public DNS"
		}
		return "it is a single-label (dotless) name, which no public CA will issue for"
	}
	if tld := h[strings.LastIndexByte(h, '.')+1:]; reservedSpecialUseTLDs[tld] {
		return "the reserved special-use TLD ." + tld + " is not publicly resolvable"
	}
	return ""
}

// detectSNIWithoutHTTPS warns when an `upstream`/`cluster` block sets a transport
// knob that only affects TLS/HTTPS dials — `sni <server-name>` or `http_reuse
// never` — but EVERY `to` backend is plaintext `http://` (gap H6). SNI lives in
// the TLS ClientHello, so on an all-plaintext upstream it has no effect; the
// connection-reuse knob is likewise pointless there. It is a WARNING, not an
// error, so a mixed-scheme pool that WILL dial an https:// backend isn't blocked.
// The warning points at the `sni`/`http_reuse` directive's own file:line.
func detectSNIWithoutHTTPS(body []cadishfile.Node, sr *SiteReport) {
	for _, n := range body {
		d, ok := n.(*cadishfile.Directive)
		if !ok || (d.Name != "upstream" && d.Name != "cluster") {
			continue
		}
		var knobs []*cadishfile.Directive
		anyTo, anyHTTPS := false, false
		for _, bn := range d.Block {
			bd, ok := bn.(*cadishfile.Directive)
			if !ok {
				continue
			}
			switch bd.Name {
			case "sni", "http_reuse":
				knobs = append(knobs, bd)
			case "to":
				for _, a := range bd.Args {
					anyTo = true
					if isHTTPSTarget(a.Raw) {
						anyHTTPS = true
					}
				}
			}
		}
		// Only warn when there IS at least one backend and none is https:// — an
		// upstream with no `to` is reported elsewhere; a mixed/https pool is fine.
		if len(knobs) == 0 || !anyTo || anyHTTPS {
			continue
		}
		for _, k := range knobs {
			sr.add(SevWarning, k.Pos, "sni-without-https",
				"`%s` has no effect without an https:// backend: every `to` in upstream %q is plaintext http://",
				k.Name, upstreamNameOf(d))
		}
	}
}

// detectInsecureOriginTLS warns when an `upstream`/`cluster` block sets
// `tls_insecure` — origin TLS verification is disabled (HAProxy `ssl verify none`),
// which is a real security relaxation (a MITM on the cadish→origin hop is no longer
// detected). It is a WARNING, not an error: the knob is a legitimate, deliberate
// escape hatch for a self-signed/internal origin, but it must never be silent. The
// warning points at the `tls_insecure` directive's own file:line and suggests the
// secure `ca_file` alternative. Modeled on detectSNIWithoutHTTPS.
func detectInsecureOriginTLS(body []cadishfile.Node, sr *SiteReport) {
	for _, n := range body {
		d, ok := n.(*cadishfile.Directive)
		if !ok || (d.Name != "upstream" && d.Name != "cluster") {
			continue
		}
		for _, bn := range d.Block {
			bd, ok := bn.(*cadishfile.Directive)
			if !ok || bd.Name != "tls_insecure" {
				continue
			}
			sr.add(SevWarning, bd.Pos, "insecure-origin-tls",
				"`tls_insecure` disables origin TLS verification for upstream %q (a MITM on the cadish→origin hop is undetectable) — prefer `ca_file <path>` to verify against a private CA",
				upstreamNameOf(d))
		}
	}
}

// isHTTPSTarget reports whether a `to` backend token dials over TLS — an explicit
// `https://` scheme. A bare host:port or `http://`/`dns://`/`k8s://` token is
// plaintext for the SNI-effect check (dns/k8s default to http per lb.parseTarget).
func isHTTPSTarget(tok string) bool {
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(tok)), "https://")
}
