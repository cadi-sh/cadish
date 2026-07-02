package server

import (
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

// TestQuerySemicolonDoesNotPoison is a cache-poisoning regression: a ';'-cloaked query
// (`/p?cb=PWNED;x=1`) must key DISTINCTLY from the plain resource (`/p`), not collapse onto
// it. Go's url.Query() drops a ';'-containing segment, which made the cache key omit query
// content the origin still receives — so a `cache_key url` entry created by the cloaked query
// would be served to a victim requesting plain `/p` (parameter cloaking). parseQueryLossless
// ('&'-only, matching the edge + the origin's raw view) closes it.
func TestQuerySemicolonDoesNotPoison(t *testing.T) {
	origin := newCountingOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, "BODY-FOR["+r.URL.RawQuery+"]")
	})
	cfg := `test.local {
	cache { ram 64MiB }
	upstream backend { to %s }
	cache_key url
	cache_ttl default ttl 60s
	header +cache_status X-Cache
}
`
	h, _ := buildHandler(t, nil, cfg, origin.srv.URL)
	doRaw := func(target string) *httptest.ResponseRecorder {
		req := httptest.NewRequest("GET", "http://test.local"+target, nil)
		req.Host = "test.local"
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// Attacker primes a ;-cloaked query.
	a := doRaw("/p?cb=PWNED;x=1")
	if got := a.Header().Get("X-Cache"); got != "MISS" {
		t.Fatalf("attacker request X-Cache=%q, want MISS", got)
	}
	// Victim's PLAIN /p must NOT be served the attacker's entry.
	b := doRaw("/p")
	if got := b.Header().Get("X-Cache"); got == "HIT" {
		t.Fatalf("CACHE POISON: plain /p served the ;-cloaked entry (body=%q)", b.Body.String())
	}
	if b.Body.String() != "BODY-FOR[]" {
		t.Errorf("victim /p body=%q, want its own empty-query body", b.Body.String())
	}
	// The cloaked query IS keyed: a second identical cloaked request HITs its own entry.
	if got := doRaw("/p?cb=PWNED;x=1").Header().Get("X-Cache"); got != "HIT" {
		t.Errorf("second cloaked request X-Cache=%q, want HIT (it has its own entry)", got)
	}
}

// TestParseQueryLosslessKeepsMalformedPercent pins the F2 fix: a query pair whose key OR
// value carries a malformed %-escape is KEPT using its raw literal, not dropped. Dropping
// (the old url.ParseQuery-mirroring behavior) made the cache key omit query content the
// origin still receives in RawQuery and the edge's URLSearchParams still keeps — a
// parameter-cloaking split-brain. The raw literal matches node's URLSearchParams.
func TestParseQueryLosslessKeepsMalformedPercent(t *testing.T) {
	got := parseQueryLossless("a=1&b=%zz")
	if len(got["a"]) != 1 || got["a"][0] != "1" {
		t.Errorf("a = %v, want [1]", got["a"])
	}
	if len(got["b"]) != 1 || got["b"][0] != "%zz" {
		t.Errorf("b = %v, want [%%zz] (malformed escape kept as literal, not dropped)", got["b"])
	}
	// A malformed escape in the NAME is kept too (the pair is not lost).
	k := parseQueryLossless("%zz=1")
	if len(k["%zz"]) != 1 || k["%zz"][0] != "1" {
		t.Errorf("malformed-key parse = %v, want map[%%zz:[1]]", k)
	}
}

// TestQueryMalformedPercentDoesNotPoison is the integration twin: a `%zz`-cloaked query
// must key DISTINCTLY from plain /p (not collapse onto it by being dropped from the key).
func TestQueryMalformedPercentDoesNotPoison(t *testing.T) {
	origin := newCountingOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, "BODY-FOR["+r.URL.RawQuery+"]")
	})
	cfg := `test.local {
	cache { ram 64MiB }
	upstream backend { to %s }
	cache_key url
	cache_ttl default ttl 60s
	header +cache_status X-Cache
}
`
	h, _ := buildHandler(t, nil, cfg, origin.srv.URL)
	doRaw := func(target string) *httptest.ResponseRecorder {
		req := httptest.NewRequest("GET", "http://test.local"+target, nil)
		req.Host = "test.local"
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	if got := doRaw("/p?a=1&b=%zz").Header().Get("X-Cache"); got != "MISS" {
		t.Fatalf("cloaked request X-Cache=%q, want MISS", got)
	}
	if got := doRaw("/p").Header().Get("X-Cache"); got == "HIT" {
		t.Fatalf("CACHE POISON: plain /p served the %%zz-cloaked entry")
	}
	if got := doRaw("/p?a=1&b=%zz").Header().Get("X-Cache"); got != "HIT" {
		t.Errorf("second cloaked request X-Cache=%q, want HIT (its own keyed entry)", got)
	}
}
