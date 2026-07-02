package pipeline

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/cadi-sh/cadish/internal/cadishfile"
)

// defaultKVMaxBytes is the default `kv_max_bytes` guardrail: objects larger than
// this are written to L1 only, never replicated through KV (design §"Size bound").
const defaultKVMaxBytes int64 = 1 << 20 // 1 MiB

// edgeConfig is the compiled `edge { … }` block. It carries two distinct things:
//
//   - Cloudflare DEPLOY IDENTITY (account / zone / worker / routes / kv namespace)
//     — consumed only by the management plane (`cadish edge deploy/enable/disable`);
//     NEVER projected into the public worker IR.
//   - edge CACHE-TIER POLICIES (per-scope local | distribute | skip, + a default)
//     — projected into the worker IR so the runtime stores each object in the right
//     tier (L1 only, L1+L2 KV, or not at all).
//
// KV (distribute) is opt-in: with no `distribute` policy and no explicit default
// of "distribute", no namespace is needed (design §7).
type edgeConfig struct {
	account     string
	zone        string
	worker      string
	routes      []string
	kvNamespace string

	defaultTier string // local|distribute|skip ("" normalized to "local")
	policies    []edgeTierRule

	// kvTTL caps KV retention (the KV `expirationTtl`) independently of the object's
	// ttl+grace. Zero => unset (use the object's ttl+grace, today's behavior).
	kvTTL time.Duration
	// kvMaxBytes is the hard size bound for the KV (L2) tier: a response body larger
	// than this is written to L1 only, never KV. Defaults to defaultKVMaxBytes (1 MiB).
	kvMaxBytes int64

	// bypassPasses opts the site into projecting the route-EXCLUSION set (D105): the
	// path patterns the worker would ONLY ever `pass` become Cloudflare routes that run
	// no worker (CF proxies them straight to origin). Default off — turning it on changes
	// production routing, so the operator opts in after reviewing the reported excludable
	// set (`cadish edge build` always prints it).
	bypassPasses bool

	// bypassPatterns are the operator-DECLARED route exclusions (`edge { bypass PATTERN… }`,
	// D105 explicit companion): path patterns the operator asserts are pure pass-through and
	// wants carved out of the worker (the HAProxy `acl … path_beg /prefix` bypass analog).
	// Each is a leading-`/` literal prefix (`/transmit`), a trailing-`*` prefix glob
	// (`/transmit*`), or an exact path; they go into EdgeIR.RouteExclusions IN ADDITION to
	// any auto-derived (`bypass_passes`) set. Declaring `bypass …` is itself the opt-in —
	// it does NOT require `bypass_passes`.
	bypassPatterns []string
}

// edgeTierRule is one per-scope edge cache-tier policy.
type edgeTierRule struct {
	scope *scope
	tier  string // local|distribute|skip
}

// validEdgeTier reports whether t is a recognized edge cache tier.
func validEdgeTier(t string) bool {
	return t == "local" || t == "distribute" || t == "skip"
}

// compileEdgeBlock parses an `edge { … }` directive into an edgeConfig. Matcher
// refs in tier policies resolve against the site's named matchers.
func compileEdgeBlock(d *cadishfile.Directive, matchers map[string]*matcher) (*edgeConfig, error) {
	if !d.HasBlock {
		return nil, &CompileError{Pos: d.Pos, Msg: "edge needs a `{ … }` block (account/zone/worker/route/kv/default/distribute)"}
	}
	ec := &edgeConfig{}
	for _, bn := range d.Block {
		bd, ok := bn.(*cadishfile.Directive)
		if !ok {
			continue
		}
		switch bd.Name {
		case "account":
			v, err := edgeOneArg(bd, "account")
			if err != nil {
				return nil, err
			}
			ec.account = v
		case "zone":
			v, err := edgeOneArg(bd, "zone")
			if err != nil {
				return nil, err
			}
			ec.zone = v
		case "worker":
			v, err := edgeOneArg(bd, "worker")
			if err != nil {
				return nil, err
			}
			ec.worker = v
		case "kv":
			v, err := edgeOneArg(bd, "kv")
			if err != nil {
				return nil, err
			}
			ec.kvNamespace = v
		case "route":
			if len(bd.Args) == 0 {
				return nil, &CompileError{Pos: bd.Pos, Msg: "edge: `route PATTERN…` needs at least one route pattern"}
			}
			for _, a := range bd.Args {
				ec.routes = append(ec.routes, a.Raw)
			}
		case "default":
			v, err := edgeOneArg(bd, "default")
			if err != nil {
				return nil, err
			}
			if !validEdgeTier(v) {
				return nil, &CompileError{Pos: bd.Pos, Msg: "edge default tier must be local, distribute, or skip, got " + quote(v)}
			}
			ec.defaultTier = v
		case "kv_ttl":
			v, err := edgeOneArg(bd, "kv_ttl")
			if err != nil {
				return nil, err
			}
			d, err := parseDuration(v)
			if err != nil {
				return nil, &CompileError{Pos: bd.Pos, Msg: "edge: kv_ttl is not a valid duration: " + err.Error()}
			}
			if d <= 0 {
				return nil, &CompileError{Pos: bd.Pos, Msg: "edge: kv_ttl must be positive, got " + quote(v)}
			}
			ec.kvTTL = d
		case "kv_max_bytes":
			v, err := edgeOneArg(bd, "kv_max_bytes")
			if err != nil {
				return nil, err
			}
			n, err := parseSize(v)
			if err != nil {
				return nil, &CompileError{Pos: bd.Pos, Msg: "edge: kv_max_bytes is not a valid size: " + err.Error()}
			}
			if n <= 0 {
				return nil, &CompileError{Pos: bd.Pos, Msg: "edge: kv_max_bytes must be positive, got " + quote(v)}
			}
			ec.kvMaxBytes = n
		case "bypass_passes":
			if len(bd.Args) != 0 {
				return nil, &CompileError{Pos: bd.Pos, Msg: "edge: `bypass_passes` is a bare toggle and takes no arguments"}
			}
			ec.bypassPasses = true
		case "bypass":
			if len(bd.Args) == 0 {
				return nil, &CompileError{Pos: bd.Pos, Msg: "edge: `bypass PATTERN…` needs at least one path pattern (e.g. `bypass /transmit* /v2/*`)"}
			}
			for _, a := range bd.Args {
				if err := validateBypassPattern(a.Raw); err != nil {
					return nil, &CompileError{Pos: bd.Pos, Msg: "edge: `bypass` " + err.Error()}
				}
				ec.bypassPatterns = append(ec.bypassPatterns, a.Raw)
			}
		case "distribute", "local", "skip":
			sc, err := parseScopeAll(bd.Args, matchers, bd.Pos)
			if err != nil {
				return nil, err
			}
			if sc == nil {
				return nil, &CompileError{Pos: bd.Pos, Msg: "edge " + bd.Name + " needs a @matcher scope (e.g. `" + bd.Name + " @html`)"}
			}
			ec.policies = append(ec.policies, edgeTierRule{scope: sc, tier: bd.Name})
		default:
			return nil, &CompileError{Pos: bd.Pos, Msg: "edge: unknown setting " + quote(bd.Name) + " (want account/zone/worker/route/kv/default/distribute/local/skip/kv_ttl/kv_max_bytes/bypass_passes/bypass)"}
		}
	}
	if ec.defaultTier == "" {
		ec.defaultTier = "local"
	}
	if ec.kvMaxBytes == 0 {
		ec.kvMaxBytes = defaultKVMaxBytes
	}
	return ec, nil
}

// validateBypassPattern rejects an operator-declared `edge { bypass … }` pattern that is
// not reducible to a Cloudflare worker-route glob. A valid pattern starts with '/' and is
// either an exact path (no '*') or a pure trailing-'*' prefix glob (`/transmit*`); a bare
// '*', a missing leading '/', or any leading/interior '*' (CF routes are prefix globs, not
// arbitrary patterns) is rejected with a clear message. Mirrors edgeir.literalPathGlob.
func validateBypassPattern(p string) error {
	if p == "" {
		return fmt.Errorf("pattern is empty")
	}
	if !strings.HasPrefix(p, "/") {
		return fmt.Errorf("pattern %q must start with '/' (a path prefix like /transmit or /transmit*)", p)
	}
	// A bare catch-all ("/" or "/*") reduces to the worker's own host/* route, so it
	// would carve out (or negate) the entire worker route instead of a sub-path — a CF
	// duplicate/negation, never the operator's intent (F next#4). Reject it: to take a
	// whole site off the edge, disable the worker, don't bypass everything.
	if p == "/" || p == "/*" {
		return fmt.Errorf("pattern %q is a catch-all that matches the whole site — it reduces to the worker's own route and cannot be a sub-path exclusion; remove the edge worker (or `edge disable`) to take the whole site origin-direct", p)
	}
	switch strings.Count(p, "*") {
	case 0:
		return nil // exact path
	case 1:
		if !strings.HasSuffix(p, "*") {
			return fmt.Errorf("pattern %q may only use '*' as a trailing prefix glob (e.g. /transmit*), not a leading/interior wildcard", p)
		}
		return nil
	default:
		return fmt.Errorf("pattern %q has more than one '*' (CF routes are <prefix>* globs, not arbitrary patterns)", p)
	}
}

// parseSize parses a byte-size literal (e.g. "1MB", "512KiB", "1048576") for the
// edge `kv_max_bytes` setting. It mirrors config.ParseSize's grammar — binary
// (KiB/MiB/GiB/TiB/PiB, ×1024) or decimal (KB/MB/GB/TB/PB, ×1000) suffixes, a bare
// "B" or no suffix for bytes, fractions allowed, case-insensitive — but lives here
// to avoid a pipeline→config import cycle.
func parseSize(s string) (int64, error) {
	raw := strings.TrimSpace(s)
	if raw == "" {
		return 0, fmt.Errorf("empty size")
	}
	lower := strings.ToLower(raw)
	units := []struct {
		suffix string
		mult   float64
	}{
		{"kib", 1 << 10}, {"mib", 1 << 20}, {"gib", 1 << 30}, {"tib", 1 << 40}, {"pib", 1 << 50},
		{"kb", 1e3}, {"mb", 1e6}, {"gb", 1e9}, {"tb", 1e12}, {"pb", 1e15},
		{"b", 1},
	}
	mult := 1.0
	numPart := lower
	for _, u := range units {
		if strings.HasSuffix(lower, u.suffix) {
			mult = u.mult
			numPart = strings.TrimSpace(lower[:len(lower)-len(u.suffix)])
			break
		}
	}
	if numPart == "" {
		return 0, fmt.Errorf("size %q has no numeric part", raw)
	}
	n, err := strconv.ParseFloat(numPart, 64)
	if err != nil {
		return 0, fmt.Errorf("invalid size %q: %v", raw, err)
	}
	if n < 0 {
		return 0, fmt.Errorf("size %q must not be negative", raw)
	}
	return int64(n * mult), nil
}

func edgeOneArg(d *cadishfile.Directive, name string) (string, error) {
	if len(d.Args) != 1 {
		return "", &CompileError{Pos: d.Pos, Msg: "edge: `" + name + "` needs exactly one value"}
	}
	return d.Args[0].Raw, nil
}
