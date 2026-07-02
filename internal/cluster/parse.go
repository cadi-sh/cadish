package cluster

import (
	"fmt"
	"net"
	"net/url"
	"strconv"

	"github.com/cadi-sh/cadish/internal/cadishfile"
	"github.com/cadi-sh/cadish/internal/lb"
)

// DefaultDataHTTPPort / DefaultDataHTTPSPort are the ports the server binds for the
// data plane when `cadish run` is started with the default -addr / -https-addr flags.
// `cadish check` has no access to those flags, so ValidatePeerReachable is invoked at
// check time with these defaults; `cadish run` re-validates against the ACTUAL flag
// values in server.NewServer (the authoritative check). Kept here so the check side and
// the run side share one source of truth for "the default listener ports".
const (
	DefaultDataHTTPPort  = 80
	DefaultDataHTTPSPort = 443
)

// Parse builds a Config from a `cluster { … }` membership directive. The block
// has NO name argument (that form is the lb pool) and accepts:
//
//	self    URL                                              (this node; ∈ peers)
//	peers   URL...                                           (repeatable; ≥1)
//	listen  IP:PORT                                          (dedicated peer listener; opt)
//	region  NAME
//	mode    read_through | owner                             (default read_through)
//	fallback strict | degraded                               (default degraded)
//	peer_store local | none                                  (default local; read_through tee)
//	health  METHOD PATH expect CODE interval D window N threshold T
//	replicas N                                               (ring vnodes; tests)
//
// Errors are positioned *cadishfile.ParseError (file:line:col: message).
func Parse(d *cadishfile.Directive) (Config, error) {
	if d.Name != "cluster" {
		return Config{}, posErrf(d.Pos, "expected `cluster` directive, got %q", d.Name)
	}
	if len(d.Args) != 0 {
		return Config{}, posErrf(d.Pos, "cluster membership block takes no name (write `cluster { peers … }`); a named `cluster NAME { to … }` is an upstream pool")
	}
	if !d.HasBlock {
		return Config{}, posErrf(d.Pos, "cluster requires a { } block")
	}
	cfg := Config{Pos: d.Pos}

	for _, n := range d.Block {
		sub, ok := n.(*cadishfile.Directive)
		if !ok {
			return Config{}, posErrf(n.Position(), "cluster: unexpected statement")
		}
		switch sub.Name {
		case "self":
			if len(sub.Args) != 1 {
				return Config{}, posErrf(sub.Pos, "self needs exactly one URL")
			}
			cfg.Self = sub.Args[0].Raw
		case "peers":
			if len(sub.Args) == 0 {
				return Config{}, posErrf(sub.Pos, "peers needs at least one peer URL")
			}
			for _, a := range sub.Args {
				t, err := lb.ParseTarget(a.Raw, a.Pos)
				if err != nil {
					return Config{}, err
				}
				cfg.Peers = append(cfg.Peers, t)
			}
		case "listen":
			if len(sub.Args) != 1 {
				return Config{}, posErrf(sub.Pos, "listen needs exactly one address (ip:port, e.g. `10.0.0.1:6081` or `:6081`)")
			}
			addr := sub.Args[0].Raw
			if _, err := listenPortOf(addr); err != nil {
				return Config{}, posErrf(sub.Args[0].Pos, "listen: %v", err)
			}
			cfg.Listen = addr
		case "region":
			if len(sub.Args) != 1 {
				return Config{}, posErrf(sub.Pos, "region needs exactly one name")
			}
			cfg.Region = sub.Args[0].Raw
		case "mode":
			m, err := parseMode(sub)
			if err != nil {
				return Config{}, err
			}
			cfg.Mode = m
		case "fallback":
			f, err := parseFallback(sub)
			if err != nil {
				return Config{}, err
			}
			cfg.Fallback = f
		case "peer_store":
			ps, err := parsePeerStore(sub)
			if err != nil {
				return Config{}, err
			}
			cfg.PeerStore = ps
		case "health":
			h, err := lb.ParseHealthSpec(sub)
			if err != nil {
				return Config{}, err
			}
			cfg.Health = h
		case "replicas":
			if len(sub.Args) != 1 {
				return Config{}, posErrf(sub.Pos, "replicas needs exactly one integer")
			}
			n, err := strconv.Atoi(sub.Args[0].Raw)
			if err != nil || n <= 0 {
				return Config{}, posErrf(sub.Args[0].Pos, "replicas must be a positive integer, got %q", sub.Args[0].Raw)
			}
			cfg.Replicas = n
		default:
			return Config{}, posErrf(sub.Pos, "cluster: unknown directive %q", sub.Name)
		}
	}

	return cfg, validate(&cfg)
}

func validate(cfg *Config) error {
	if cfg.Region == "" {
		return posErrf(cfg.Pos, "cluster: `region` is required")
	}
	if len(cfg.Peers) == 0 {
		return posErrf(cfg.Pos, "cluster: at least one `peers` URL is required")
	}
	if cfg.Self == "" {
		return posErrf(cfg.Pos, "cluster: `self` is required (this node's peer URL)")
	}
	// Self must be one of the configured peers, normalized through the same target
	// parser so http://h:80 and h:80 compare equal.
	selfT, err := lb.ParseTarget(cfg.Self, cfg.Pos)
	if err != nil {
		return err
	}
	// Owner-mode self-identification (IsSelf/OwnsKey) compares the ring owner's
	// resolved base URL against `self`. That equality only holds when `self` is a
	// static http(s):// URL: for a dynamic dns:// / k8s:// self the ring resolves
	// to concrete IP endpoints while `self` stays the unresolved scheme/host, so
	// this node would never recognize itself as owner and would self-proxy every
	// key it owns (a wasted loopback hop; correct but silently degraded). Making
	// dynamic self work is a larger design change — for now fail closed with a
	// clear message so an operator can't unknowingly run the degraded config.
	if selfT.Scheme != lb.SchemeStatic {
		return posErrf(cfg.Pos, "cluster: `self` must be a static http(s):// URL (got %q); a dynamic dns:// / k8s:// `self` is not supported for owner-mode self-identification — set `self` to this node's concrete http(s):// address", cfg.Self)
	}
	// With dynamic discovery (dns://, k8s://) the peer set is resolved at runtime
	// and won't textually list `self`, so we only enforce membership when EVERY
	// peer is a static URL (the case where the set is fully known at parse time).
	allStatic := true
	found := false
	for _, p := range cfg.Peers {
		if p.Scheme != lb.SchemeStatic {
			allStatic = false
		}
		if p.Raw == selfT.Raw {
			found = true
		}
	}
	if allStatic && !found {
		return posErrf(cfg.Pos, "cluster: `self` %q must be one of the `peers`", cfg.Self)
	}
	cfg.Self = selfT.Raw // store the normalized form so PeerID(self) matches
	return nil
}

func parseMode(d *cadishfile.Directive) (Mode, error) {
	if len(d.Args) != 1 {
		return 0, posErrf(d.Pos, "mode needs exactly one keyword (read_through | owner)")
	}
	switch d.Args[0].Raw {
	case "read_through":
		return ModeReadThrough, nil
	case "owner":
		return ModeOwner, nil
	default:
		return 0, posErrf(d.Args[0].Pos, "unknown cluster mode %q (want read_through | owner)", d.Args[0].Raw)
	}
}

func parsePeerStore(d *cadishfile.Directive) (PeerStore, error) {
	if len(d.Args) != 1 {
		return 0, posErrf(d.Pos, "peer_store needs exactly one keyword (local | none)")
	}
	switch d.Args[0].Raw {
	case "local":
		return PeerStoreLocal, nil
	case "none":
		return PeerStoreNone, nil
	default:
		return 0, posErrf(d.Args[0].Pos, "unknown cluster peer_store %q (want local | none)", d.Args[0].Raw)
	}
}

func parseFallback(d *cadishfile.Directive) (Fallback, error) {
	if len(d.Args) != 1 {
		return 0, posErrf(d.Pos, "fallback needs exactly one keyword (strict | degraded)")
	}
	switch d.Args[0].Raw {
	case "strict":
		return FallbackStrict, nil
	case "degraded":
		return FallbackDegraded, nil
	default:
		return 0, posErrf(d.Args[0].Pos, "unknown cluster fallback %q (want strict | degraded)", d.Args[0].Raw)
	}
}

func posErrf(p cadishfile.Pos, format string, args ...any) error {
	return &cadishfile.ParseError{File: p.File, Line: p.Line, Col: p.Col, Msg: fmt.Sprintf(format, args...)}
}

// selfPortOf returns the TCP port `self` resolves to: the URL's explicit port, or the
// scheme default (http→80, https→443). `self` is always a normalized static http(s)://
// URL by the time this is called (validate enforces SchemeStatic).
func selfPortOf(rawURL string) (int, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return 0, err
	}
	if p := u.Port(); p != "" {
		n, err := strconv.Atoi(p)
		if err != nil {
			return 0, fmt.Errorf("non-numeric port %q", p)
		}
		return n, nil
	}
	if u.Scheme == "https" {
		return DefaultDataHTTPSPort, nil
	}
	return DefaultDataHTTPPort, nil
}

// listenPortOf validates a `listen` address (host:port with a numeric, in-range port)
// and returns its port. A bare `:6081` is accepted (host empty ⇒ all interfaces).
func listenPortOf(addr string) (int, error) {
	_, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return 0, fmt.Errorf("address %q must be host:port (e.g. `10.0.0.1:6081` or `:6081`): %v", addr, err)
	}
	n, err := strconv.Atoi(portStr)
	if err != nil || n < 1 || n > 65535 {
		return 0, fmt.Errorf("address %q has a non-numeric or out-of-range port", addr)
	}
	return n, nil
}

// ValidatePeerReachable reports an error when this node's `self` peer port is served by
// NO listener that carries PLAIN peer traffic — the standalone-TLS trap CAD-43 closes.
//
// Peers reach a node by dialing its `self` URL over plain HTTP (the peer client does not
// follow redirects and cannot verify a cert against a bare IP). A port is peer-reachable
// only if a listener answers plain, un-redirected HTTP there:
//
//   - the dedicated peer listener (`cluster { listen … }`) — always plain, and gated to
//     ONLY peer traffic (server.peerListenHandler); or
//   - the data HTTP listener (`-addr`, default :80) — but ONLY when this node does NOT
//     terminate TLS. When it does, :80 is the HTTP→HTTPS redirect (it 301s a peer read)
//     and :443 fails cert verification against an IP, so the data plane cannot carry
//     peer traffic at all — a `listen` port is then mandatory.
//
// httpPort/httpsPort are the data-plane ports the process binds; tlsTerminated marks TLS
// mode. `cadish check` passes the DEFAULT ports (it has no -addr flag); server.NewServer
// passes the ACTUAL flag values (authoritative). It also rejects a `listen` port that
// collides with a data-plane listener (that would fail to bind with a confusing EADDRINUSE).
func (c Config) ValidatePeerReachable(httpPort, httpsPort int, tlsTerminated bool) error {
	if c.Self == "" {
		return nil // a missing self is already a validate() error
	}
	selfPort, err := selfPortOf(c.Self)
	if err != nil {
		return posErrf(c.Pos, "cluster: cannot determine the port of `self` %q: %v", c.Self, err)
	}

	// Ports the process binds for the data plane.
	dataBound := map[int]bool{httpPort: true}
	if tlsTerminated {
		dataBound[httpsPort] = true
	}

	// Ports that carry plain, un-redirected peer traffic.
	reachable := map[int]bool{}
	if !tlsTerminated {
		reachable[httpPort] = true
	}
	if c.Listen != "" {
		lp, err := listenPortOf(c.Listen)
		if err != nil {
			return posErrf(c.Pos, "cluster: `listen`: %v", err)
		}
		if dataBound[lp] {
			return posErrf(c.Pos, "cluster: `listen` port %d collides with the data-plane listener (%s); the peer listener needs its own dedicated port", lp, boundPortsDesc(httpPort, httpsPort, tlsTerminated))
		}
		reachable[lp] = true
	}

	if reachable[selfPort] {
		return nil
	}

	if tlsTerminated && c.Listen == "" {
		return posErrf(c.Pos, "cluster: this node terminates TLS, so the data plane (:%d HTTP→HTTPS redirect, :%d TLS) cannot carry plain peer traffic — a peer dialing :%d is 301'd and one dialing :%d fails cert verification against an IP. `self` %q (port %d) is reachable by no peer listener; add a dedicated plain peer listener `cluster { listen <ip>:%d }` and point `self`/`peers` at that port", httpPort, httpsPort, httpPort, httpsPort, c.Self, selfPort, selfPort)
	}
	return posErrf(c.Pos, "cluster: `self` %q (port %d) is served by no listener this node opens (%s); set `self`/`peers` to a served port or add a dedicated peer listener `cluster { listen <ip>:%d }`", c.Self, selfPort, reachablePortsDesc(httpPort, tlsTerminated, c.Listen), selfPort)
}

// boundPortsDesc describes the data-plane listener ports for an error message.
func boundPortsDesc(httpPort, httpsPort int, tlsTerminated bool) string {
	if tlsTerminated {
		return fmt.Sprintf("-addr :%d and -https-addr :%d", httpPort, httpsPort)
	}
	return fmt.Sprintf("-addr :%d", httpPort)
}

// reachablePortsDesc describes the peer-reachable ports for an error message.
func reachablePortsDesc(httpPort int, tlsTerminated bool, listen string) string {
	var s string
	if !tlsTerminated {
		s = fmt.Sprintf("data HTTP :%d", httpPort)
	} else {
		s = "no plain data listener (TLS is terminated)"
	}
	if listen != "" {
		s += ", cluster listen " + listen
	}
	return s
}
