package server

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cadi-sh/cadish/internal/cluster"
)

// startPeerNode builds and starts a real TLS-terminating cadish Server that opens a
// dedicated cluster peer listener at listenAddr (CAD-43). selfAddr is this node's peer
// URL host:port (== listenAddr), peers is the full peer set (host:port list). It returns
// the running Server; cleanup is registered. The data-plane :80/:443 bind ephemeral ports
// (unused by the peer-listener tests).
func startPeerNode(t *testing.T, host, originURL, selfAddr, listenAddr string, peers []string) *Server {
	t.Helper()
	certFile, keyFile := writeSelfSignedCert(t, host)
	peerLines := ""
	for _, p := range peers {
		peerLines += " http://" + p
	}
	cfgText := fmt.Sprintf(`%s {
	tls { cert %s key %s }
	cache { ram 64MiB }
	upstream backend { to %s }
	trust_proxy 127.0.0.0/8 ::1/128
	cluster {
		self   http://%s
		peers %s
		listen %s
		region gra
		mode   read_through
	}
	cache_ttl default ttl 60s
	header +cache_status X-Cache
}
`, host, certFile, keyFile, originURL, selfAddr, peerLines, listenAddr)

	cfg := loadCfg(t, cfgText)
	srv, err := NewServer(cfg, freeAddr(t), Options{Logger: discardLogger(), HTTPSAddr: freeAddr(t)})
	if err != nil {
		t.Fatalf("NewServer:\n%s\nerr: %v", cfgText, err)
	}
	serveErr := make(chan error, 1)
	go func() { serveErr <- srv.ListenAndServe() }()
	t.Cleanup(func() {
		_ = srv.Shutdown(testCtx(t))
		<-serveErr
	})
	waitPeerListener(t, listenAddr)
	return srv
}

// waitPeerListener blocks until the peer listener at addr answers, so a test does not
// race the goroutine that starts serving. The probe carries NO hop marker, so the guard
// rejects it with 403 BEFORE the data-plane handler runs — confirming the listener is up
// without triggering an origin fetch (which would skew origin-hit assertions).
func waitPeerListener(t *testing.T, addr string) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for {
		req, _ := http.NewRequest("GET", "http://"+addr+"/.cadish/ping", nil)
		resp, err := http.DefaultClient.Do(req)
		if err == nil {
			resp.Body.Close()
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("peer listener %s never came up: %v", addr, err)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// peerGet issues a GET to a peer listener with an optional hop-header value (empty ⇒ no
// header). It returns status, body, and the X-Cache header.
func peerGet(t *testing.T, addr, path, hop string) (int, string, string) {
	t.Helper()
	req, err := http.NewRequest("GET", "http://"+addr+path, nil)
	if err != nil {
		t.Fatalf("new req: %v", err)
	}
	if hop != "" {
		req.Header.Set(cluster.HopHeader, hop)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET %s: %v", path, err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b), resp.Header.Get("X-Cache")
}

// TestPeerListener_ServesPeerReadPlainDespiteTLS is the core CAD-43 proof: a
// TLS-terminating node opens a dedicated plain-HTTP peer listener that (a) serves a
// hop-marked peer read over PLAIN HTTP with NO TLS redirect, (b) caches it, and (c)
// rejects any non-peer / wrong-region request with 403.
func TestPeerListener_ServesPeerReadPlainDespiteTLS(t *testing.T) {
	var originHits atomic.Int64
	origin := newCountingOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		originHits.Add(1)
		_, _ = io.WriteString(w, "peer-body "+r.URL.Path)
	})

	peerAddr := freeAddr(t)
	startPeerNode(t, "peer.local", origin.srv.URL, peerAddr, peerAddr, []string{peerAddr, "127.0.0.1:1"})

	// (c) A request WITHOUT the hop marker is rejected — not a plain-HTTP TLS bypass.
	if code, _, _ := peerGet(t, peerAddr, "/a.txt", ""); code != http.StatusForbidden {
		t.Fatalf("non-peer request: status=%d, want 403", code)
	}
	// (c) A hop marker for an UNKNOWN region is rejected.
	if code, _, _ := peerGet(t, peerAddr, "/a.txt", "other-region"); code != http.StatusForbidden {
		t.Fatalf("wrong-region request: status=%d, want 403", code)
	}

	// (a) A hop-marked peer read is served PLAIN (200, not a 301 to HTTPS) despite TLS.
	code, body, xc := peerGet(t, peerAddr, "/a.txt", "gra")
	if code != http.StatusOK {
		t.Fatalf("peer read: status=%d body=%q, want 200 (no TLS redirect)", code, body)
	}
	if body != "peer-body /a.txt" {
		t.Fatalf("peer read body=%q", body)
	}
	if xc != "MISS" {
		t.Errorf("first peer read X-Cache=%q, want MISS", xc)
	}

	// (b) A second peer read is a HIT — the object was cached on this node.
	code, _, xc = peerGet(t, peerAddr, "/a.txt", "gra")
	if code != http.StatusOK {
		t.Fatalf("second peer read: status=%d", code)
	}
	if xc != "HIT" {
		t.Errorf("second peer read X-Cache=%q, want HIT", xc)
	}
	if got := originHits.Load(); got != 1 {
		t.Errorf("origin hits=%d, want 1 (second read from cache)", got)
	}
}

// TestPeerListener_TwoNodeReadThrough proves two nodes cluster over the dedicated peer
// listener: node A's read-through on a local miss fetches a B-owned key from node B via
// B's dedicated peer listener (plain HTTP, TLS terminated on both). Origin is touched
// once — the object comes from B's cache, over the new listener.
func TestPeerListener_TwoNodeReadThrough(t *testing.T) {
	var originHits atomic.Int64
	origin := newCountingOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		originHits.Add(1)
		_, _ = io.WriteString(w, "cluster-body "+r.URL.Path)
	})

	addrA := freeAddr(t)
	addrB := freeAddr(t)
	peers := []string{addrA, addrB}
	srvA := startPeerNode(t, "peer.local", origin.srv.URL, addrA, addrA, peers)
	startPeerNode(t, "peer.local", origin.srv.URL, addrB, addrB, peers)

	// Find a key the ring assigns to node B (so A must read-through to B, not serve locally).
	mA := srvA.handler.route.Load().sites[0].Cluster
	var key string
	for i := 0; i < 200; i++ {
		k := fmt.Sprintf("/obj/%d.bin", i)
		if owner, ok := mA.Owner(k); ok && owner == "http://"+addrB {
			key = k
			break
		}
	}
	if key == "" {
		t.Fatal("could not find a key owned by node B")
	}

	// Warm B's cache directly over its peer listener (a hop-marked read → served locally,
	// cached from origin). Host defaults to addrB, matching what A's read-through will send.
	if code, _, _ := peerGet(t, addrB, key, "gra"); code != http.StatusOK {
		t.Fatalf("warm B: status=%d", code)
	}
	if got := originHits.Load(); got != 1 {
		t.Fatalf("origin hits after warming B=%d, want 1", got)
	}

	// Drive a FRESH client request (no hop header) into node A's data-plane handler. A's
	// local cache misses; read-through routes the B-owned key to B over B's peer listener,
	// which serves it from cache — NO new origin hit.
	req, _ := http.NewRequest("GET", "http://"+addrA+key, nil)
	req.RemoteAddr = "127.0.0.1:12345" // a trusted-proxy peer so any forwarded headers are honored
	rec := httptest.NewRecorder()
	srvA.handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("node A read-through: status=%d body=%q", rec.Code, rec.Body.String())
	}
	if body := rec.Body.String(); body != "cluster-body "+key {
		t.Fatalf("node A read-through body=%q", body)
	}
	if got := originHits.Load(); got != 1 {
		t.Errorf("origin hits after A read-through=%d, want 1 (served from B over the peer listener)", got)
	}
}

// TestPeerListener_RunRejectsUnreachableSelf proves the AUTHORITATIVE run-side validation
// (server.NewServer): a standalone-TLS config whose `self` port no listener serves is
// rejected at startup — the same trap `cadish check` catches.
func TestPeerListener_RunRejectsUnreachableSelf(t *testing.T) {
	certFile, keyFile := writeSelfSignedCert(t, "peer.local")
	origin := newCountingOrigin(t, func(w http.ResponseWriter, r *http.Request) {})
	cfgText := fmt.Sprintf(`peer.local {
	tls { cert %s key %s }
	cache { ram 8MiB }
	upstream backend { to %s }
	trust_proxy 10.0.0.0/8
	cluster {
		self   http://10.0.0.1:6081
		peers  http://10.0.0.1:6081 http://10.0.0.2:6081
		region gra
	}
	cache_ttl default ttl 60s
}
`, certFile, keyFile, origin.srv.URL)
	cfg := loadCfg(t, cfgText)
	// Default data-plane flags (:80/:443) → the standalone-TLS trap.
	_, err := NewServer(cfg, ":80", Options{Logger: discardLogger(), HTTPSAddr: ":443"})
	if err == nil {
		t.Fatal("NewServer accepted a standalone-TLS config with an unreachable cluster self port")
	}
}
