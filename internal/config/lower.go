package config

import (
	"fmt"

	"github.com/cadi-sh/cadish/internal/cadishfile"
	"github.com/cadi-sh/cadish/internal/cfsign"
	"github.com/cadi-sh/cadish/internal/cluster"
	"github.com/cadi-sh/cadish/internal/lb"
	"github.com/cadi-sh/cadish/internal/origin"
	"github.com/cadi-sh/cadish/internal/origin/httporigin"
	"github.com/cadi-sh/cadish/internal/origin/s3origin"
)

// lower.go is the SINGLE typed lowering of a site's origin-layer setup directives
// (`upstream`/`cluster`/`origin chain`) — CAD-60. Before this file the meaning of
// those directives was derived twice from the same untyped AST: once by buildOrigins
// (which parses AND constructs live pools), once by the former
// validateOriginStructure (a hand-copy of buildOrigins's STRUCTURAL checks used by
// `cadish check`). The two were kept in sync by hand — the exact drift class arch
// review §5 R1 named.
//
// Now there is ONE structural traversal (walkUpstreamDirectives) and ONE per-upstream
// parse (lowerOne → a typed, provenance-carrying upstreamSpec). The build path
// (buildOrigins) runs lowerOne then constructOne; the check/validate path
// (lowerOrigins) runs lowerOne only and discards the spec (the returned error IS the
// diagnostic). Construction stays entirely in config — the goal is not to move it, it
// is to give check a typed view produced by the SAME code path config consumes
// (parse → lower → build). See developer-docs/specs/single-lowering.md.

// upstreamKindTag classifies which origin an `upstream`/`cluster` block builds. It is
// the discriminant buildOne dispatched on inline; lowerOne now records it on the spec
// so constructOne can rebuild the exact same origin without re-deriving anything.
type upstreamKindTag int

const (
	upstreamS3      upstreamKindTag = iota // has a `bucket` → s3origin
	upstreamSigned                         // has a `sign cloudfront …` → cfsign.Origin
	upstreamTrivial                        // single static `to`, no lb features → httporigin
	upstreamPool                           // everything else → *lb.Upstream pool
)

// upstreamSpec is the typed lowering of ONE `upstream`/`cluster` block: the
// classification plus every parsed sub-spec buildOne derived, and NOTHING
// constructed. constructOne turns it into a live origin.Origin. It carries pos (the
// pool directive's source position) so a consumer reports findings at the exact
// position — the provenance the untyped AST re-walks kept losing.
type upstreamSpec struct {
	name string
	pos  cadishfile.Pos
	dir  *cadishfile.Directive // retained for the k8s-backend probe at construct time
	kind upstreamKindTag

	// upstreamS3
	s3Endpoint string
	s3Bucket   string
	s3Creds    s3Creds
	s3Region   string

	// upstreamSigned
	signTo string
	sign   signConfig

	// shared by upstreamTrivial + upstreamPool
	host lb.HostHeaderPolicy
	tp   transportPolicy

	// upstreamTrivial
	trivialTarget lb.Target

	// upstreamPool
	lbCfg lb.Config
}

// walkUpstreamDirectives is THE single structural traversal of a site's
// `upstream`/`cluster`/`origin` setup directives, shared by buildOrigins (the real
// build) and lowerOrigins (the `cadish check` pre-flight) so the two can never derive
// different structure from the same AST. It enforces every structural invariant —
// a pool needs a name, names are unique, the site declares ≥1 upstream, and an
// `origin chain` references only declared upstreams — and invokes onUpstream once per
// REAL pool directive (a nameless `cluster { peers … }` membership block is skipped,
// exactly as buildOrigins skips it), in source order. onUpstream does the per-item
// work: lowering only (check) or lowering + construction (build). It returns the
// parsed `origin chain` member names for the caller to resolve into the default
// origin.
//
// Error strings/positions match the former buildOrigins + validateOriginStructure
// byte-for-byte (compileErr and (*pipeline.CompileError).Error() render identically),
// so unifying the two paths changes no diagnostic.
func walkUpstreamDirectives(site *cadishfile.Site, onUpstream func(d *cadishfile.Directive, name string) error) (chainNames []string, err error) {
	declared := map[string]bool{}
	for _, n := range site.Body {
		d, ok := n.(*cadishfile.Directive)
		if !ok {
			continue
		}
		switch d.Name {
		case "upstream", "cluster":
			// A nameless `cluster { peers … }` is a membership block (internal/cluster),
			// not an upstream pool — it is built separately by buildCluster. Skip it here.
			if d.Name == "cluster" && cluster.IsMembershipBlock(d) {
				continue
			}
			if len(d.Args) < 1 {
				return nil, compileErr(d.Pos, d.Name+" needs a name")
			}
			name := d.Args[0].Raw
			if declared[name] {
				return nil, compileErr(d.Pos, "duplicate "+d.Name+" "+quoteName(name))
			}
			declared[name] = true
			if err := onUpstream(d, name); err != nil {
				return nil, err
			}
		case "origin":
			names, perr := parseOriginChain(d)
			if perr != nil {
				return nil, perr
			}
			chainNames = names
		}
	}
	if len(declared) == 0 {
		return nil, fmt.Errorf("%s: site %q has no `upstream` to fetch from", site.Pos, firstAddr(site))
	}
	for _, nm := range chainNames {
		if !declared[nm] {
			return nil, fmt.Errorf("%s: origin chain references undeclared upstream %q", site.Pos, nm)
		}
	}
	return chainNames, nil
}

// lowerOne parses and classifies ONE `upstream`/`cluster` block into a typed
// upstreamSpec WITHOUT constructing anything. It is the pure half of the former
// buildOne: same dispatch, same parse helpers, same order of checks — so the errors it
// surfaces (missing `to`, malformed sign/host_header/transport/lb config) are
// identical to what buildOne surfaced.
//
// openFiles gates the FILESYSTEM side of the per-upstream transport policy (the
// `ca_file` PEM): true on the build path (`cadish run` / config.Load), false on the
// check/validate + admin-sandbox path (no host-file read oracle; a missing CA is a
// deploy-time WARNING, not a structural error). It is the same openFiles convention
// buildGeo/parseTransportPolicy already use.
func (so *siteOrigins) lowerOne(d *cadishfile.Directive, name string, openFiles bool) (upstreamSpec, error) {
	spec := upstreamSpec{name: name, pos: d.Pos, dir: d}

	bucket, hasSign := scanUpstreamFlags(d)

	// S3-compatible upstream: a `bucket` directive selects s3origin. Credentials are
	// read from the block (`access_key`/`secret_key`/`region`, env-substituted at load),
	// or `anonymous` (also implied when no creds are given) for a public bucket.
	if bucket != "" {
		to := firstTo(d)
		if to == "" {
			return spec, compileErr(d.Pos, "upstream "+quoteName(name)+" has a bucket but no `to` endpoint")
		}
		creds := parseS3Creds(d)
		region := creds.region
		if region == "" {
			region = "us-east-1"
		}
		spec.kind = upstreamS3
		spec.s3Endpoint = to
		spec.s3Bucket = bucket
		spec.s3Creds = creds
		spec.s3Region = region
		return spec, nil
	}

	// Signed HTTP upstream (CloudFront): a `sign cloudfront …` directive. The
	// distribution is the upstream's `to`; parseSign validates the STRUCTURE (key-pair
	// id, key path, ttl) — the PEM is read only at construct time (cfsign.NewFromPEM),
	// so the check path never touches the filesystem.
	if hasSign {
		to := firstTo(d)
		if to == "" {
			return spec, compileErr(d.Pos, "upstream "+quoteName(name)+" has no `to` backend")
		}
		sc, err := parseSign(d)
		if err != nil {
			return spec, err
		}
		spec.kind = upstreamSigned
		spec.signTo = to
		spec.sign = sc
		return spec, nil
	}

	// Host-header policy (`host_header preserve|origin|<value>`), default preserve.
	hh, err := parseHostHeader(d)
	if err != nil {
		return spec, err
	}
	// Transport knobs (sni / http_reuse / tls_insecure / ca_file / alpn). openFiles
	// gates the ca_file PEM read.
	tp, err := parseTransportPolicy(d, openFiles)
	if err != nil {
		return spec, err
	}
	spec.host = hh
	spec.tp = tp

	// Validate the pool block via lb.ParseUpstream/ParseCluster (Config.Validate) for
	// BOTH trivial and pooled upstreams. It rejects an unknown/typo'd inner key (G4:
	// `host_hedaer` → silent default Host → Apache 421) and a malformed
	// sticky/policy/health/timeout line — the same parse the runtime pool construction
	// uses. CAD-60 latent-drift fix: buildOne's trivial FAST PATH used to SKIP this
	// parse, silently accepting a typo'd single-backend upstream that `cadish check`
	// (which parsed every pool) rejected — a check-stricter-than-run divergence that let
	// the 421-causing typo reach production. Now BOTH check and run lower through here,
	// so both reject it. For a VALID trivial upstream this parse succeeds and its cfg is
	// discarded (construction still takes the httporigin fast path below), so a config
	// that built before builds byte-identically. See spec §7.
	cfg, err := parseLBConfig(d)
	if err != nil {
		return spec, err
	}

	// Trivial upstream — a single static `to` with no load-balancing features — stays a
	// plain httporigin on the hot single-origin path. The single `to` is validated +
	// NORMALIZED through the SAME lb.ParseTarget the pooled path uses (closing the
	// scheme-less / SSRF-literal divergences buildOne's comment documents).
	if isTrivialUpstream(d) {
		rawTo, toPos := firstToArg(d)
		tgt, terr := lb.ParseTarget(rawTo, toPos)
		if terr != nil {
			return spec, terr
		}
		spec.kind = upstreamTrivial
		spec.trivialTarget = tgt
		return spec, nil
	}

	// Everything else is a load-balanced pool (one or many backends).
	spec.kind = upstreamPool
	spec.lbCfg = cfg
	return spec, nil
}

// constructOne turns a lowered upstreamSpec into a live origin.Origin — the
// construction half of the former buildOne. It performs the ONLY I/O in the origin
// build (cfsign PEM read, DNS resolution inside lb.New) and records the sticky spec +
// lb pool (for Start) as side effects on so, byte-identically to buildOne. It runs
// ONLY on the build path; the check/validate path stops after lowerOne.
func (so *siteOrigins) constructOne(spec upstreamSpec) (origin.Origin, error) {
	switch spec.kind {
	case upstreamS3:
		return s3origin.New(s3origin.Config{
			Endpoint:     spec.s3Endpoint,
			Region:       spec.s3Region,
			Bucket:       spec.s3Bucket,
			AccessKey:    spec.s3Creds.access,
			SecretKey:    spec.s3Creds.secret,
			Anonymous:    spec.s3Creds.anonymous,
			UsePathStyle: true,
		}), nil

	case upstreamSigned:
		signer, err := cfsign.NewFromPEM(spec.signTo, spec.sign.keyPairID, spec.sign.pemPath)
		if err != nil {
			return nil, compileErr(spec.pos, "upstream "+quoteName(spec.name)+": "+err.Error())
		}
		return cfsign.NewOrigin(signer, spec.sign.ttl), nil

	case upstreamTrivial:
		opts := []httporigin.Option{httporigin.WithHostPolicy(spec.host.Policy, spec.host.Value)}
		if spec.tp.sni != "" {
			opts = append(opts, httporigin.WithSNI(spec.tp.sni))
		}
		if spec.tp.disableReuse {
			opts = append(opts, httporigin.WithDisableKeepAlives(true))
		}
		if spec.tp.insecure {
			opts = append(opts, httporigin.WithInsecureTLS(true))
		}
		if spec.tp.caPool != nil {
			opts = append(opts, httporigin.WithRootCAs(spec.tp.caPool))
		}
		if len(spec.tp.alpn) != 0 {
			opts = append(opts, httporigin.WithALPN(spec.tp.alpn))
		}
		return httporigin.New(spec.trivialTarget.Raw, opts...)

	case upstreamPool:
		cfg := spec.lbCfg
		cfg.HostHeader = spec.host
		cfg.SNI = spec.tp.sni
		cfg.DisableReuse = spec.tp.disableReuse
		// TLSVERIFY: config is authoritative (it loaded the CA pool and enforced the
		// tls_insecure⊕ca_file exclusion in lowerOne); set the resolved values on the
		// pool so the origin factory, health probe and fingerprint all see them.
		cfg.Insecure = spec.tp.insecure
		cfg.CAFile = spec.tp.caFile
		cfg.RootCAs = spec.tp.caPool
		cfg.CAPEMHash = spec.tp.caPEMHash
		cfg.ALPN = spec.tp.alpn
		opts := []lb.Option{}
		if so.epRes != nil && directiveHasK8sBackend(spec.dir) {
			opts = append(opts, lb.WithEndpointResolver(so.epRes))
		}
		up, err := lb.New(cfg, opts...)
		if err != nil {
			return nil, compileErr(spec.pos, spec.dir.Name+" "+quoteName(spec.name)+": "+err.Error())
		}
		if cfg.Sticky != nil {
			so.sticky[spec.name] = cfg.Sticky
		}
		so.pools = append(so.pools, up)
		return up, nil
	}
	return nil, compileErr(spec.pos, "internal: unknown upstream kind")
}

// lowerOrigins is the check/validate entry: it runs the SAME structural traversal and
// per-upstream lowering the build path runs, and discards the constructed-nothing IR.
// It replaces the former validateOriginStructure — instead of a hand-copy of
// buildOrigins's structural checks, it IS buildOrigins's structural half (lowerOne with
// openFiles=false), so a site that lowers clean here builds clean at run time. The
// first structural problem is returned as a positioned error, identical to what
// config.Load would surface.
func lowerOrigins(site *cadishfile.Site, openFiles bool) error {
	// A throwaway siteOrigins gives lowerOne its sticky map / epRes receiver; nothing
	// it might record (sticky, pools) is read on the validate path.
	so := &siteOrigins{
		origins: map[string]origin.Origin{},
		sticky:  map[string]*lb.StickySpec{},
	}
	_, err := walkUpstreamDirectives(site, func(d *cadishfile.Directive, name string) error {
		_, lerr := so.lowerOne(d, name, openFiles)
		return lerr
	})
	return err
}
