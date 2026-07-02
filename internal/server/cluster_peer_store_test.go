package server

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cadi-sh/cadish/internal/config"
)

// storeKeyFor is the deterministic raw cache key a node builds under the pinned
// `cache_key method host path`. httptest servers all listen on 127.0.0.1, and the
// host token is normalized (port stripped), so every node keys an object under
// "GET\x1f127.0.0.1\x1f<path>". Reconstructing it lets a test probe a node's local
// store directly (the raw key contains \x1f bytes, which cannot travel in a real HTTP
// response header, so it is rebuilt here rather than read back from a header).
func storeKeyFor(path string) string {
	return "GET\x1f127.0.0.1\x1f" + path
}

// buildReadThroughNodes stands up n read_through cluster nodes sharing one origin,
// each carrying the given `peer_store` line (empty ⇒ the default, `peer_store local`).
// Every node exposes the cache status (X-Cache) so a test can read HIT/MISS behavior,
// and pins `cache_key method host path` so the store key is deterministic
// (storeKeyFor). Used by the CAD-52 replication tests.
func buildReadThroughNodes(t *testing.T, n int, originURL, peerStoreLine string) []*clusterNode {
	t.Helper()
	nodes := make([]*clusterNode, n)
	for i := range nodes {
		sh := &settableHandler{}
		srv := httptest.NewServer(sh)
		nodes[i] = &clusterNode{srv: srv, sh: sh, name: fmt.Sprintf("node%d", i)}
		t.Cleanup(srv.Close)
	}
	peerList := ""
	for _, nd := range nodes {
		peerList += " " + nd.srv.URL
	}
	for i, nd := range nodes {
		psLine := ""
		if peerStoreLine != "" {
			psLine = "\n\t\t" + peerStoreLine
		}
		cfgText := fmt.Sprintf(`test.local {
	cache { ram 64MiB }
	upstream backend { to %s }
	trust_proxy 127.0.0.0/8 ::1/128
	cache_key method host path
	cluster {
		self   %s
		peers %s
		region gra
		mode   read_through%s
	}
	cache_ttl default ttl 60s
	header +cache_status X-Cache
}
`, originURL, nd.srv.URL, peerList, psLine)
		dir := t.TempDir()
		path := filepath.Join(dir, "Cadishfile")
		if err := os.WriteFile(path, []byte(cfgText), 0o644); err != nil {
			t.Fatalf("write config: %v", err)
		}
		cfg, err := config.Load(path)
		if err != nil {
			t.Fatalf("node %d load: %v\n%s", i, err, cfgText)
		}
		t.Cleanup(func() { _ = cfg.Close() })
		h := NewHandler(cfg, Options{Logger: discardLogger()})
		t.Cleanup(h.Shutdown)
		nd.h = h
		nd.cfg = cfg
		nd.sh.h.Store(h)
	}
	return nodes
}

// getViaResp is getVia but also returns the response headers (for X-Cache / X-Cache-Key).
func getViaResp(t *testing.T, node *clusterNode, path string) (int, string, http.Header) {
	t.Helper()
	resp, err := http.Get(node.srv.URL + path)
	if err != nil {
		t.Fatalf("GET %s via %s: %v", path, node.name, err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b), resp.Header
}

// localStoreHas reports whether node's OWN cache store holds rawKey (the raw cache key
// the node built for the object). It uses the live routing table's store — the same
// one the handler tees into.
func localStoreHas(node *clusterNode, rawKey string) bool {
	st := node.h.route.Load().sites[0].Store
	r, ok := st.Get(rawKey)
	if ok && r != nil {
		r.Close()
	}
	return ok
}

// pickOwnerAsker returns the read-through owner of key and one non-owner asker.
func pickOwnerAsker(t *testing.T, nodes []*clusterNode, key string) (owner, asker *clusterNode) {
	t.Helper()
	ownerURL := ownerOf(nodes, key)
	for _, nd := range nodes {
		if nd.srv.URL == ownerURL {
			owner = nd
		}
	}
	for _, nd := range nodes {
		if nd != owner {
			asker = nd
			break
		}
	}
	if owner == nil || asker == nil {
		t.Fatalf("could not pick owner/asker for key %q (owner=%s)", key, ownerURL)
	}
	return owner, asker
}

// TestCluster_ReadThrough_PeerStoreNone proves the CAD-52 knob: with `peer_store none`
// a peer-sourced read is served THROUGH to the client but NEVER teed into the asker's
// local cache — so a hot key stays "cached once per region" on its owning peer instead
// of replicating onto every node that serves it. The asker's local store must stay
// empty for the key, and a repeat request must miss locally and read through the peer
// again (origin is never touched a second time).
func TestCluster_ReadThrough_PeerStoreNone(t *testing.T) {
	var originHits atomic.Int64
	originSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		originHits.Add(1)
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, "payload "+r.URL.Path)
	}))
	defer originSrv.Close()

	nodes := buildReadThroughNodes(t, 3, originSrv.URL, "peer_store none")
	const key = "/videos/clip.mp4"
	owner, asker := pickOwnerAsker(t, nodes, key)

	// Warm the OWNER from origin (one origin hit).
	if code, body, _ := getViaResp(t, owner, key); code != 200 || body != "payload "+key {
		t.Fatalf("warm owner: %d %q", code, body)
	}
	if got := originHits.Load(); got != 1 {
		t.Fatalf("origin hits after warming owner = %d, want 1", got)
	}

	// Asker reads through the peer. Response is correct, no new origin hit.
	code, body, _ := getViaResp(t, asker, key)
	if code != 200 || body != "payload "+key {
		t.Fatalf("asker read-through: %d %q", code, body)
	}
	if got := originHits.Load(); got != 1 {
		t.Fatalf("origin hits after asker read-through = %d, want 1 (served from peer)", got)
	}
	rawKey := storeKeyFor(key)

	// The core assertion: the peer-sourced read was NOT stored on the asker. peer_store
	// none never opens a cache writer, so this is deterministic (no commit race). Give a
	// brief grace window to make doubly sure a late commit isn't in flight.
	deadline := time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(deadline) {
		if localStoreHas(asker, rawKey) {
			t.Fatalf("peer_store none: key %q was teed into the asker's local store (must not be)", rawKey)
		}
		time.Sleep(20 * time.Millisecond)
	}

	// A repeat asker request must miss locally and read through the peer AGAIN (never a
	// local HIT), and origin is still touched exactly once.
	code, body, hdr := getViaResp(t, asker, key)
	if code != 200 || body != "payload "+key {
		t.Fatalf("asker repeat: %d %q", code, body)
	}
	if xc := hdr.Get("X-Cache"); xc == "HIT" {
		t.Errorf("peer_store none: asker repeat was a local HIT (%q) — the response was cached locally", xc)
	}
	if got := originHits.Load(); got != 1 {
		t.Errorf("origin hits after asker repeat = %d, want 1 (served through the peer both times)", got)
	}
}

// TestCluster_ReadThrough_PeerStoreLocalDefault pins the DEFAULT (unchanged) behavior:
// with no `peer_store` line, a peer read-through IS teed into the asker's local cache,
// so the asker holds its own copy (a repeat request is a local HIT, no peer hop). This
// is the historical replicate-locally behavior CAD-52 keeps as the default.
func TestCluster_ReadThrough_PeerStoreLocalDefault(t *testing.T) {
	var originHits atomic.Int64
	originSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		originHits.Add(1)
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, "payload "+r.URL.Path)
	}))
	defer originSrv.Close()

	// No peer_store line ⇒ default (local). An explicit `peer_store local` would be
	// equivalent; the empty form pins that the DEFAULT is store-local.
	nodes := buildReadThroughNodes(t, 3, originSrv.URL, "")
	const key = "/videos/clip.mp4"
	owner, asker := pickOwnerAsker(t, nodes, key)

	if code, body, _ := getViaResp(t, owner, key); code != 200 || body != "payload "+key {
		t.Fatalf("warm owner: %d %q", code, body)
	}

	// Asker reads through the peer; the default tees it locally.
	code, body, _ := getViaResp(t, asker, key)
	if code != 200 || body != "payload "+key {
		t.Fatalf("asker read-through: %d %q", code, body)
	}
	rawKey := storeKeyFor(key)
	if got := originHits.Load(); got != 1 {
		t.Fatalf("origin hits after asker read-through = %d, want 1", got)
	}

	// The default stores locally. The tee commit races the client's read completion, so
	// poll: the key must appear in the asker's local store, and a repeat must HIT locally.
	stored := false
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if localStoreHas(asker, rawKey) {
			stored = true
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !stored {
		t.Fatalf("default peer_store local: key %q never appeared in the asker's local store", rawKey)
	}

	// A repeat asker request is now a LOCAL HIT (no peer hop, no origin hit).
	hit := false
	for i := 0; i < 50; i++ {
		code, body, hdr := getViaResp(t, asker, key)
		if code != 200 || body != "payload "+key {
			t.Fatalf("asker repeat: %d %q", code, body)
		}
		if hdr.Get("X-Cache") == "HIT" {
			hit = true
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !hit {
		t.Error("default peer_store local: asker repeat never became a local HIT")
	}
	if got := originHits.Load(); got != 1 {
		t.Errorf("origin hits = %d, want 1 (peer + local cache only)", got)
	}
}
