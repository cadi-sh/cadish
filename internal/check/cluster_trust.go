package check

import (
	"net"
	"net/netip"
	"net/url"
	"strings"

	"github.com/cadi-sh/cadish/internal/cadishfile"
)

// This file holds the cluster peer-listener trust check: a `cluster { … }` membership
// block whose peer/self IPs are not covered by any site's `trust_proxy` set, which
// silently breaks the inter-node loop guard. Registered through the CAD-58 site-rule
// registry (siteRules); the cross-site trust_proxy union it needs is precomputed once per
// file (siteRuleCtx.trustProxyAll) by collectTrustProxies.

// detectClusterPeerWithoutTrustProxy warns when a site declares a `cluster { … }`
// membership block (with `listen` and/or `peers`) but the peer/self IP addresses are NOT
// covered by any site's `trust_proxy` CIDRs.
//
// WHY (the loop-guard). Peers forward a request to the owning node stamped with the
// X-Cadish-Peer hop header so the receiver serves it locally instead of re-forwarding.
// The receiver honors that header ONLY when the immediate socket peer is a trusted proxy
// (geo.PeerTrusted against the site's TrustedProxies) — otherwise it STRIPS it and treats
// the request as a fresh client request. So if the peer/self addresses are not in any
// site's trust_proxy set, a peer-forwarded request loses its guard and can be re-forwarded
// (an owner-routing loop / read-through storm). The fix is to declare the peer network via
// `trust_proxy …`.
//
// Matching is exact and conservative: it parses the host of each `self`/`peers` URL to a
// literal IP and checks containment in the trusted-CIDR union. A peer given as a HOSTNAME
// (dns:// / k8s:// dynamic discovery, or a DNS name) is skipped silently — resolution is a
// runtime concern the linter cannot perform. A bad/unparseable trust_proxy CIDR is ignored
// here (it is reported as an error by the value validators). It is a WARNING: an operator
// running peers over a genuinely trusted link they declared elsewhere is the norm, and a
// hostname-only peer set produces no finding at all.
func detectClusterPeerWithoutTrustProxy(body []cadishfile.Node, sr *SiteReport, trusted []netip.Prefix) {
	// Find the cluster MEMBERSHIP block: `cluster { … }` with no name arg (a
	// `cluster NAME { to … }` is an lb pool, a different directive).
	var cl *cadishfile.Directive
	for _, n := range body {
		d, ok := n.(*cadishfile.Directive)
		if !ok || d.Name != "cluster" || len(d.Args) != 0 || !d.HasBlock {
			continue
		}
		cl = d
		break
	}
	if cl == nil {
		return
	}

	// Gather the self + peer address strings and whether a dedicated listener is set.
	hasListen := false
	var addrs []string
	for _, bn := range cl.Block {
		bd, ok := bn.(*cadishfile.Directive)
		if !ok {
			continue
		}
		switch bd.Name {
		case "listen":
			hasListen = true
		case "self":
			for _, a := range bd.Args {
				addrs = append(addrs, a.Raw)
			}
		case "peers":
			for _, a := range bd.Args {
				addrs = append(addrs, a.Raw)
			}
		}
	}
	// The trust dependence exists for both the dedicated peer listener and the plain
	// data-plane peers; fire only when there is something addressable to check.
	if !hasListen && len(addrs) == 0 {
		return
	}

	// Collect the literal-IP peer/self addresses NOT covered by any trusted CIDR.
	// De-dupe so `self` (which is also one of `peers`) is reported once.
	seen := map[string]bool{}
	var uncovered []string
	for _, raw := range addrs {
		ip, ok := clusterHostIP(raw)
		if !ok {
			continue // a hostname / dynamic scheme — resolution is a runtime concern
		}
		if prefixesContain(trusted, ip) {
			continue
		}
		key := ip.String()
		if seen[key] {
			continue
		}
		seen[key] = true
		uncovered = append(uncovered, key)
	}
	if len(uncovered) == 0 {
		return
	}

	sr.add(SevWarning, cl.Pos, "cluster-peer-untrusted",
		"cluster peer/self IP(s) %s are not covered by any site's `trust_proxy` (nor a `geo { trust_proxy … }`); the inter-node loop guard (the X-Cadish-Peer hop header) is honored only when the forwarding peer's socket address is a trusted proxy — an uncovered peer's forwarded request is stripped and re-served as a fresh client request, so it can re-forward and loop (an owner-routing loop / read-through storm). Add the peer network to `trust_proxy …` (e.g. `trust_proxy 10.0.0.0/8`)",
		strings.Join(uncovered, ", "))
}

// clusterHostIP extracts the literal IP address from a `self`/`peers` value. The value is
// normally a URL (`http://10.0.0.1:6081`) but a bare `host:port` or bare `host` is handled
// too. It returns ok=false when the host is a DNS name / dynamic scheme (dns://, k8s://) —
// i.e. anything that is not already a literal IP — because those resolve only at runtime.
func clusterHostIP(raw string) (netip.Addr, bool) {
	host := raw
	if u, err := url.Parse(raw); err == nil && u.Host != "" {
		host = u.Hostname()
	} else if h, _, err := net.SplitHostPort(raw); err == nil {
		host = h
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}, false
	}
	return addr.Unmap(), true
}

// prefixesContain reports whether ip falls inside any prefix. Mismatched address families
// are handled by Prefix.Contains (it returns false), so a v4 peer against a v6-only
// trust set is correctly reported uncovered.
func prefixesContain(prefixes []netip.Prefix, ip netip.Addr) bool {
	for _, p := range prefixes {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// collectTrustProxies returns the UNION of the trust_proxy CIDRs declared across the given
// site bodies — both the standalone site-level `trust_proxy <CIDR…>` directive and the
// `geo { trust_proxy <CIDR…> }` block (the same two sources config.buildSiteTrustProxies
// unions at runtime). A malformed CIDR is skipped silently: the value validators report it
// as a positioned error, and this set is only consulted to SUPPRESS a warning, so dropping
// an unparseable entry never hides a real problem. A bare IP (no `/bits`) is accepted as a
// host prefix (/32 or /128) for tolerance.
func collectTrustProxies(bodies [][]cadishfile.Node) []netip.Prefix {
	var out []netip.Prefix
	appendArgs := func(args []cadishfile.Arg) {
		for _, a := range args {
			if p, err := netip.ParsePrefix(a.Raw); err == nil {
				out = append(out, p)
				continue
			}
			if ip, err := netip.ParseAddr(a.Raw); err == nil {
				out = append(out, netip.PrefixFrom(ip, ip.BitLen()))
			}
		}
	}
	for _, body := range bodies {
		for _, n := range body {
			d, ok := n.(*cadishfile.Directive)
			if !ok {
				continue
			}
			switch d.Name {
			case "trust_proxy":
				appendArgs(d.Args)
			case "geo":
				for _, bn := range d.Block {
					if bd, ok := bn.(*cadishfile.Directive); ok && bd.Name == "trust_proxy" {
						appendArgs(bd.Args)
					}
				}
			}
		}
	}
	return out
}
