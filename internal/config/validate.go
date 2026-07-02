package config

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/cadi-sh/cadish/internal/cadishfile"
	"github.com/cadi-sh/cadish/internal/cluster"
	"github.com/cadi-sh/cadish/internal/pipeline"
	"github.com/cadi-sh/cadish/internal/tlsacme"
)

// ValidateStructure performs the STRUCTURAL build validation that config.Load
// (the `cadish run` build path) does, but WITHOUT any network/DNS/bind/store
// side effects. It is the pre-flight gate behind `cadish check`: a config that
// ValidateStructure accepts will not fail config.Load at config-build time.
//
// It mirrors config.Load up to (and including) the per-site origin-layer wiring:
//   - parse + env substitute + group expansion,
//   - per-site import splice (the same FileImportResolver run uses),
//   - pipeline.Compile (pure),
//   - the origin-layer STRUCTURE: every site needs an upstream, upstream/cluster
//     names are unique, each pool's lb config parses + validates (e.g. a malformed
//     `sticky` line), and an `origin chain` only references declared upstreams.
//
// It deliberately does NOT construct origins (no lb.Upstream → no DNS resolve, no
// s3/cfsign client, no k8s API client), open cache stores, create temp dirs, or
// probe geo databases — those are either real I/O or handled by check's own
// value validators. The goal is the invariant: `cadish check` exits 0 ⇒ `cadish
// run` will not fail at config-build time.
//
// name is the diagnostic source name; baseDir is the directory imports resolve
// against (matching loadFromSource). The first structural problem is returned as
// a positioned error ("file:line:col: msg"), identical to what config.Load would
// surface, so check prints the same diagnostic run would.
func ValidateStructure(name, src, baseDir string) error {
	return validateStructure(name, src, baseDir, pipeline.FileImportResolver(baseDir), false)
}

// ValidateStructureFile is ValidateStructure for a file on disk: it reads the
// file and resolves imports/relative paths against the file's own directory,
// matching config.Load.
func ValidateStructureFile(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return ValidateStructure(path, string(data), filepath.Dir(path))
}

// ValidateStructureSandboxed is the sandboxed variant for the admin playground:
// it performs NO filesystem access. Import directives splice to nothing (the
// playground submits self-contained buffers and blocks imports), so a site's
// own body is validated as-is. Like ValidateStructure it has no network/DNS/bind
// side effects.
func ValidateStructureSandboxed(name, src string) error {
	noImports := func(path string) ([]cadishfile.Node, error) { return nil, nil }
	return validateStructure(name, src, ".", noImports, true)
}

// validateStructure is the shared core: parse + env-substitute + group-expand,
// then validate each site's structure using the given import resolver (file-based
// for the CLI, a no-op for the sandbox).
func validateStructure(name, src, baseDir string, resolve func(string) ([]cadishfile.Node, error), sandbox bool) error {
	file, err := cadishfile.Parse(name, []byte(src))
	if err != nil {
		return err
	}
	// SANDBOX (admin /api/validate): NEVER resolve `{$VAR}` against the real environment. A
	// structural validator echoes its argument into the error message (e.g. `ram {$SECRET}` →
	// "invalid size \"<resolved value>\""), so substituting the live env would let a
	// token-authed caller exfiltrate any environment variable (S3 secret_key, auth_token,
	// signing keys) one per request — the sandbox, not the token, is the trust boundary
	// (matching /api/source's secret redaction). Resolve placeholders to empty in the sandbox;
	// the CLI `cadish check` path keeps os.LookupEnv (it already runs with the operator's env).
	lookup := os.LookupEnv
	if sandbox {
		lookup = func(string) (string, bool) { return "", false }
	}
	cadishfile.SubstituteEnv(file, lookup)

	// Run the SAME global `*FromFile` constructors loadFromSource runs, in the same
	// order. Each parses + validates one global block (admin, access_log, strict_host,
	// security, proxy_protocol) and is pure (no I/O), so check surfaces a malformed
	// global block — a missing `admin auth_token` (B2), `proxy_protocol { trust <bad
	// cidr> }` (B1), `access_log on`, a `strict_host` argument — exactly as run does,
	// closing the global slice of the check↔run divergence.
	if _, err := adminFromFile(file); err != nil {
		return err
	}
	if _, err := accessLogOffFromFile(file); err != nil {
		return err
	}
	if _, err := strictHostFromFile(file); err != nil {
		return err
	}
	if _, err := securityFromFile(file); err != nil {
		return err
	}
	if _, err := proxyProtocolFromFile(file); err != nil {
		return err
	}
	if _, err := serverConfigFromFile(file); err != nil {
		return err
	}

	// Expand `group { … }` site-groups exactly as loadFromSource does, so a
	// per-tenant site is validated the way it will actually serve.
	sites, err := cadishfile.ExpandGroups(file.Sites)
	if err != nil {
		return err
	}

	// Reproduce loadFromSource's zero-sites rejection (config.go: `len(cfg.Sites)==0 &&
	// !opts.AllowNoSites`) so `cadish check` exits non-zero on a site-less config exactly
	// as `cadish run` does — closing the pre-flight-gate drift where a global-only or empty
	// config passed check (validateStructure looped zero sites and returned nil) yet run
	// rejected it (F6). This path is the CLI/admin gate ONLY: the ingress and gateway
	// controllers construct their globals-only base via config.Load with AllowNoSites=true
	// and never route through validateStructure, so their legitimate no-sites config stays
	// exempt by construction. The message matches loadFromSource verbatim so check and run
	// print the identical diagnostic.
	if len(sites) == 0 {
		return fmt.Errorf("%s: config defines no sites", name)
	}

	for _, site := range sites {
		if err := validateSiteStructure(site, baseDir, resolve, sandbox); err != nil {
			return err
		}
	}

	// Cluster peer-listener reachability (CAD-43): a `cluster { self … }` port that no
	// listener will serve degrades the cluster to "every node isolated + peer health
	// flapping" at runtime — the standalone-TLS trap. Reproduce run's server-side check
	// (server.NewServer → cluster.Config.ValidatePeerReachable) here so `cadish check`
	// catches it too. `check` has no -addr/-https-addr flags, so it assumes the DEFAULT
	// data-plane ports (:80/:443); `run` re-validates against the real flags. This is a
	// whole-config pass (TLS termination is a server-global property that flips whether
	// :80 is a redirect), so it runs after the per-site loop.
	if err := validateClusterReachability(sites, resolve); err != nil {
		return err
	}
	return nil
}

// validateClusterReachability is the check-time twin of the server's startup peer-port
// validation (see cluster.Config.ValidatePeerReachable). It determines TLS termination
// across all sites, then validates each `cluster { self … }` port against the DEFAULT
// data-plane ports plus any `cluster { listen … }`. A malformed membership block is left
// to validateSiteStructure (which reports the positioned parse error first); this pass
// only runs cluster.Parse to read an already-valid block's self/listen.
func validateClusterReachability(sites []*cadishfile.Site, resolve func(string) ([]cadishfile.Node, error)) error {
	// Splice each site (a cluster/tls block may live in an import) so the verdict matches
	// run's, which builds from the spliced site. A splice error here is already surfaced
	// by validateSiteStructure, so fall back to the unspliced site rather than duplicating it.
	spliced := make([]*cadishfile.Site, len(sites))
	tlsTerminated := false
	for i, site := range sites {
		sp, err := pipeline.SpliceImports(site, resolve)
		if err != nil {
			spliced[i] = site
			continue
		}
		spliced[i] = sp
		sc, _ := tlsacme.SiteConfigFromSite(sp)
		if sc.TLS.Mode == tlsacme.ModeACME || sc.TLS.Mode == tlsacme.ModeStatic {
			tlsTerminated = true
		}
	}
	for _, site := range spliced {
		d := findMembershipBlock(site)
		if d == nil {
			continue
		}
		cfg, err := cluster.Parse(d)
		if err != nil {
			continue // already reported by validateSiteStructure
		}
		if err := cfg.ValidatePeerReachable(cluster.DefaultDataHTTPPort, cluster.DefaultDataHTTPSPort, tlsTerminated); err != nil {
			return err
		}
	}
	return nil
}

// validateSiteStructure runs the side-effect-free structural validation for one
// site: import splice, pipeline compile, and the origin-layer structure. It
// reuses the SAME splice/compile entry points config.buildSite uses, so a site
// that validates here builds at run time.
func validateSiteStructure(site *cadishfile.Site, baseDir string, resolve func(string) ([]cadishfile.Node, error), sandbox bool) error {
	// Splice imports BEFORE compiling, exactly as buildSite does (a leftover
	// import is a compile error). The file resolver reads fragment files relative
	// to baseDir — the same I/O run performs; it does NOT touch the network.
	spliced, err := pipeline.SpliceImports(site, resolve)
	if err != nil {
		return err
	}
	if _, err := pipeline.Compile(spliced); err != nil {
		return err
	}
	// Origin-layer STRUCTURE: lower the site's upstream/cluster/origin directives with
	// the SAME lowerOne the build path (buildOrigins) runs, but WITHOUT constructing any
	// origin (openFiles=false ⇒ no ca_file PEM read, no DNS/S3/cfsign/k8s client). This
	// REPLACES the former validateOriginStructure hand-mirror (CAD-60): a config that
	// lowers clean here builds clean at run time, by construction, not by hand-kept
	// parity.
	if err := lowerOrigins(spliced, false); err != nil {
		return err
	}

	// Reproduce run's cluster MEMBERSHIP build so a malformed `cluster { … }` block fails
	// `check` the way it fails `run` (R08). lowerOrigins SKIPS the nameless
	// membership block (it is not an lb pool), but config.buildCluster builds it at
	// config-load via cluster.Parse — which produces every positioned membership error
	// (region/peers/self/mode/fallback/health/replicas), the exact failures `check` exists
	// to pre-empt. cluster.Parse is PURE (no filesystem, no network), so it runs on both
	// the CLI and admin-sandbox paths. cluster.New is deliberately NOT called here: it runs
	// lb's initial DNS resolution (a `dns://` peer would be looked up), and every STRUCTURAL
	// membership error already lives in Parse — so Parse alone keeps check network-free and
	// faithful.
	if d := findMembershipBlock(spliced); d != nil {
		if _, err := cluster.Parse(d); err != nil {
			return err
		}
	}

	// The remaining per-site constructors run does at config-build time, reused here
	// (not reimplemented) so check stays a faithful pre-flight:
	//   - standalone `trust_proxy <CIDR…>` (pure) — bad CIDR (B1),
	//   - the `cache { … }` block structure (pure) — `ram` with no size, etc.,
	//   - the `geo { … }` block: CIDRs/sources/region_header structure, and (outside
	//     the sandbox) the existence of the referenced cidr/maxmind FILE,
	//   - (outside the sandbox) the existence of a static `tls { cert … key … }`
	//     keypair on disk (TLS-D1).
	if _, err := buildSiteTrustProxies(spliced); err != nil {
		return err
	}
	if _, _, _, _, err := parseCacheBlock(spliced); err != nil {
		return err
	}
	// Validate the geo block's STRUCTURE (CIDRs, sources present, kinds, region_header)
	// WITHOUT opening any source file — openFiles=false in BOTH the CLI and sandbox
	// paths. File EXISTENCE is a deploy-time precondition, not a config-structure
	// error (configs are routinely authored on one host for a different deploy host —
	// the shipped s3-cdn example references `/etc/cadish/keys/…`), so a missing
	// cidr/maxmind/cert/key/PEM is surfaced as a WARNING by check's value pass
	// (fileExistenceWarnings in internal/check), not a hard build error here.
	if _, _, _, _, err := buildGeo(spliced, baseDir, false); err != nil {
		return err
	}
	return nil
}
