package server

import (
	"net/http"
	"testing"

	"github.com/cadi-sh/cadish/internal/pipeline"
)

// TestRedirectPassthrough verifies a 3xx from the origin reaches the client as that
// 3xx (with Location) rather than being mistranslated to 502 (closes the "3xx →
// 502" issue) — and that cadish never follows it (SSRF guard, security review #1).
func TestRedirectPassthrough(t *testing.T) {
	origin := newCountingOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", "https://elsewhere.example/login")
		w.WriteHeader(http.StatusFound) // 302
	})
	h, _ := buildHandler(t, nil, cfgBasic, origin.srv.URL)

	rec := do(h, "GET", "http://test.local/needs-redirect", nil)
	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d, want 302 (passthrough, not 502)", rec.Code)
	}
	if loc := rec.Header().Get("Location"); loc != "https://elsewhere.example/login" {
		t.Fatalf("Location = %q, want the origin's redirect target", loc)
	}
}

// TestRedirectNoStoreCacheControl verifies that a `redirect … no_store` directive
// adds Cache-Control: no-store, no-cache, must-revalidate, private to the 3xx
// response, and that a plain redirect (without no_store) does NOT.
func TestRedirectNoStoreCacheControl(t *testing.T) {
	const cfgNoStore = `test.local {
	upstream backend { to %s }
	redirect ^/pers 302 https://test.local/personalized no_store
	redirect ^/fixed 301 https://test.local/static
	cache_ttl default ttl 60s
}
`
	h, _ := buildHandler(t, nil, cfgNoStore, "http://127.0.0.1:1") // origin unreachable — short-circuit fires first

	const wantCC = "no-store, no-cache, must-revalidate, private"

	// A redirect with no_store must carry Cache-Control.
	recNoStore := do(h, "GET", "http://test.local/pers", nil)
	if recNoStore.Code != http.StatusFound {
		t.Fatalf("no_store redirect: status = %d, want 302", recNoStore.Code)
	}
	if cc := recNoStore.Header().Get("Cache-Control"); cc != wantCC {
		t.Errorf("no_store redirect: Cache-Control = %q, want %q", cc, wantCC)
	}

	// A plain redirect must NOT carry Cache-Control.
	recPlain := do(h, "GET", "http://test.local/fixed", nil)
	if recPlain.Code != http.StatusMovedPermanently {
		t.Fatalf("plain redirect: status = %d, want 301", recPlain.Code)
	}
	if cc := recPlain.Header().Get("Cache-Control"); cc != "" {
		t.Errorf("plain redirect: Cache-Control = %q, want empty", cc)
	}
}

// TestShortCircuitHeaderBlock (CAD-3) verifies the `respond`/`redirect`
// `{ header … }` block ops are applied to the short-circuit response: set ops land
// (and may override the synthetic's default Content-Type), append ops accumulate,
// and the ops run AFTER the no_store Cache-Control (an explicit op in the
// operator's own block refines it). The edge worker (entry.js) mirrors this — the
// conformance fixture 80-shortcircuit-headers pins the decisions Go==JS.
func TestShortCircuitHeaderBlock(t *testing.T) {
	const cfg = `test.local {
	upstream backend { to %s }
	respond /maintenance 503 "Down" {
		header Retry-After 120
		header Content-Type "text/html; charset=utf-8"
	}
	redirect ^/pers 302 https://test.local/personalized no_store {
		header X-Redirect-By cadish
		header +Link "</a>; rel=one"
		header +Link "</b>; rel=two"
	}
	cache_ttl default ttl 60s
}
`
	h, _ := buildHandler(t, nil, cfg, "http://127.0.0.1:1") // origin unreachable — short-circuits fire first

	// respond: ops applied after the base headers, so Content-Type is overridable.
	recSyn := do(h, "GET", "http://test.local/maintenance", nil)
	if recSyn.Code != http.StatusServiceUnavailable {
		t.Fatalf("respond: status = %d, want 503", recSyn.Code)
	}
	if got := recSyn.Header().Get("Retry-After"); got != "120" {
		t.Errorf("respond: Retry-After = %q, want %q", got, "120")
	}
	if got := recSyn.Header().Get("Content-Type"); got != "text/html; charset=utf-8" {
		t.Errorf("respond: Content-Type = %q, want the block's override", got)
	}
	if body := recSyn.Body.String(); body != "Down" {
		t.Errorf("respond: body = %q, want %q", body, "Down")
	}

	// redirect: Location + no_store Cache-Control stay intact; ops land on top.
	recRdr := do(h, "GET", "http://test.local/pers", nil)
	if recRdr.Code != http.StatusFound {
		t.Fatalf("redirect: status = %d, want 302", recRdr.Code)
	}
	if loc := recRdr.Header().Get("Location"); loc != "https://test.local/personalized" {
		t.Errorf("redirect: Location = %q, want the TARGET", loc)
	}
	if cc := recRdr.Header().Get("Cache-Control"); cc != "no-store, no-cache, must-revalidate, private" {
		t.Errorf("redirect: Cache-Control = %q, want the no_store value", cc)
	}
	if got := recRdr.Header().Get("X-Redirect-By"); got != "cadish" {
		t.Errorf("redirect: X-Redirect-By = %q, want %q", got, "cadish")
	}
	if links := recRdr.Header().Values("Link"); len(links) != 2 || links[0] != "</a>; rel=one" || links[1] != "</b>; rel=two" {
		t.Errorf("redirect: Link values = %q, want both appended in order", links)
	}
}

// TestShortCircuitHeaderOpsRuntimeGuard (CAD-3): the runtime applier skips
// Location and Content-Length DEFENSIVELY even though the compiler already rejects
// them — belt and braces for the open-redirect authority guard (a header op must
// never displace an authority-guarded redirect target, whatever produced the ops).
func TestShortCircuitHeaderOpsRuntimeGuard(t *testing.T) {
	hdr := http.Header{}
	hdr.Set("Location", "https://test.local/real")
	hdr.Set("Content-Length", "0")
	applyShortCircuitHeaderOps(hdr, []pipeline.HeaderOp{
		{Op: pipeline.OpSet, Name: "location", Value: "https://evil.example/"},
		{Op: pipeline.OpRemove, Name: "LOCATION"},
		{Op: pipeline.OpAppend, Name: "Location", Value: "https://evil.example/2"},
		{Op: pipeline.OpSet, Name: "content-length", Value: "9999"},
		{Op: pipeline.OpSet, Name: "X-Ok", Value: "yes"},
	})
	if got := hdr.Get("Location"); got != "https://test.local/real" {
		t.Errorf("Location = %q — a header op must never touch it", got)
	}
	if got := hdr.Values("Location"); len(got) != 1 {
		t.Errorf("Location values = %q — append must be skipped", got)
	}
	if got := hdr.Get("Content-Length"); got != "0" {
		t.Errorf("Content-Length = %q — a header op must never touch it", got)
	}
	if got := hdr.Get("X-Ok"); got != "yes" {
		t.Errorf("X-Ok = %q, want the unprotected op applied", got)
	}
}
