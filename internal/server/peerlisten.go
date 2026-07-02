package server

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"strconv"

	"github.com/cadi-sh/cadish/internal/cluster"
)

// The DEDICATED CLUSTER PEER LISTENER (CAD-43).
//
// A `cluster { listen <ip:port> }` block opens a plain-HTTP listener whose ONLY job is
// to carry inter-node peer traffic (read-through fetches and owner-route hops) in the
// standalone-TLS bare-metal topology, where the data plane is a :80 HTTP→HTTPS redirect
// + a :443 TLS listener and neither can serve plain peer reads (a peer dialing :80 is
// 301'd; one dialing https://IP:443 fails cert verification against an IP).
//
// It serves the SAME data-plane handler as :443 (same site selection, same cache
// read-through, no TLS redirect — the redirect lives only in the tlsacme :80 handler,
// not in the data-plane handler), so a peer read behaves exactly as it would arriving on
// a plain data listener in the k8s topology.
//
// SECURITY POSTURE (fail-closed, but network-trust-assuming):
//
//   - The listener admits ONLY requests that carry the existing cluster hop marker
//     (X-Cadish-Peer) stamped with one of THIS node's cluster regions; everything else
//     gets 403. So it never becomes an anonymous plain-HTTP mirror of a TLS-only site's
//     content for arbitrary clients — a bare browser request to the peer port is refused.
//
//   - The marker is the ONLY authentication. It is a fixed, guessable string (the region
//     name), so a host that can reach the peer port AND knows the region can spoof it and
//     read cached content over plain HTTP. This is the SAME trust model the data plane
//     already uses for X-Cadish-Peer (handler.go honors the marker only from a
//     `trust_proxy` peer and strips it otherwise). The operational assumption is therefore
//     that `cluster listen` is bound to a PRIVATE address on a FIREWALLED peer subnet, and
//     that the peer subnet is declared in `trust_proxy` (required anyway for the loop guard
//     to survive into the handler). We deliberately do NOT add a second, weaker auth here;
//     firewalling the peer network is the boundary (documented in docs/cadishfile-reference.md).
//
// LIFECYCLE: peer listeners are bound ONCE at startup (like the :443 listener) and are
// fixed for the process lifetime. A reload that changes `cluster listen` cannot rebind
// the socket, so ApplyConfig WARNs (warnReloadFootguns) that a restart is required rather
// than silently ignoring the change. The region set the guard consults IS read live, so a
// reload that only changes regions (not the listen address) takes effect without a restart.

// peerListenHandler wraps the data-plane handler for a dedicated cluster peer listener.
// It rejects (403) any request that does not carry the X-Cadish-Peer hop marker stamped
// with a current cluster region, then delegates to next. regions is read live (per
// request) so a reload that changes the region set is honored without a restart.
func peerListenHandler(next http.Handler, regions func() map[string]struct{}) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		v := r.Header.Get(cluster.HopHeader)
		if v == "" {
			http.Error(w, "cadish: this is a cluster peer listener; requests must carry the "+cluster.HopHeader+" marker", http.StatusForbidden)
			return
		}
		if _, ok := regions()[v]; !ok {
			http.Error(w, "cadish: cluster peer listener rejected an unknown "+cluster.HopHeader+" region", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// clusterRegions returns the live cluster region set from the current config (refreshed
// on reload). It reads s.cfg under mu so a reload swap is observed.
func (s *Server) clusterRegions() map[string]struct{} {
	s.mu.Lock()
	cfg := s.cfg
	s.mu.Unlock()
	return cfg.ClusterRegions()
}

// startPeerListeners opens the dedicated plain-HTTP cluster peer listener(s) declared by
// `cluster { listen … }` and starts serving the peer-guarded data-plane handler on each,
// tracking them for graceful shutdown. It is a no-op when no peer listener is declared
// (zero cost for a non-clustered or k8s-topology cadish). All listeners are opened before
// any is served, so a bind failure on one closes the others and returns the error
// (startup fails cleanly, no half-open listeners). Called once from ListenAndServe.
func (s *Server) startPeerListeners() error {
	addrs := s.cfg.ClusterListenAddrs()
	if len(addrs) == 0 {
		return nil
	}
	// Open every listener first so a late bind failure aborts cleanly.
	lns := make([]net.Listener, 0, len(addrs))
	for _, addr := range addrs {
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			for _, l := range lns {
				_ = l.Close()
			}
			return fmt.Errorf("cluster peer listener %s: %w", addr, err)
		}
		lns = append(lns, ln)
	}
	h := peerListenHandler(s.handler, s.clusterRegions)
	s.mu.Lock()
	for i, ln := range lns {
		srv := &http.Server{
			Handler:           h,
			ReadHeaderTimeout: serverReadHeaderTimeout,
			ReadTimeout:       serverInboundReadTimeout(s.cfg),
			IdleTimeout:       serverInboundIdleTimeout(s.cfg),
			MaxHeaderBytes:    serverMaxHeaderBytes,
			// WriteTimeout intentionally unset (streaming media), matching the data plane.
		}
		s.peerServers = append(s.peerServers, srv)
		addr := addrs[i]
		l := ln
		go func() {
			if err := srv.Serve(l); err != nil && !errors.Is(err, http.ErrServerClosed) {
				if s.log != nil {
					s.log.Error("cadish cluster peer listener stopped", "addr", addr, "err", err)
				}
			}
		}()
		if s.log != nil {
			s.log.Info("cadish cluster peer listener", "addr", addr)
		}
	}
	s.mu.Unlock()
	return nil
}

// validateClusterReachability is the authoritative run-time twin of check's
// config.validateClusterReachability: it validates every `cluster { self … }` port
// against the listeners this process will ACTUALLY open (the real -addr / -https-addr
// ports + any `cluster listen`), erroring on a self port that no listener serves. Called
// from NewServer so `cadish run` fails loudly instead of degrading at runtime.
func (s *Server) validateClusterReachability() error {
	clusters := s.cfg.Clusters()
	if len(clusters) == 0 {
		return nil
	}
	httpPort := portFromAddr(s.httpAddr, cluster.DefaultDataHTTPPort)
	httpsPort := portFromAddr(s.httpsAddr, cluster.DefaultDataHTTPSPort)
	tlsTerminated := s.NeedsTLS()
	for _, m := range clusters {
		if err := m.Config().ValidatePeerReachable(httpPort, httpsPort, tlsTerminated); err != nil {
			return err
		}
	}
	return nil
}

// portFromAddr extracts the TCP port from a listen address (":80", "127.0.0.1:8080"),
// falling back to def when the address is empty or unparseable.
func portFromAddr(addr string, def int) int {
	if addr == "" {
		return def
	}
	_, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return def
	}
	n, err := strconv.Atoi(portStr)
	if err != nil {
		return def
	}
	return n
}
