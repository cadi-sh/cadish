package server

import (
	"io"
	"net/http"
	"strconv"
	"testing"
)

// TestCacheTTLRemainingHeaderHitMiss covers `header +cache_ttl_remaining NAME`: the
// response carries the remaining fresh TTL in whole seconds on a HIT and is ABSENT on
// a MISS (no stored object on first fetch). Driven by an injected clock so the exact
// remaining value is deterministic: with a 60s TTL and the clock advanced 10s between
// the warming MISS and the HIT, remaining = 60 − 10 = 50 (and age = 10 — the
// X-Age/X-TTL pair sums to the assigned TTL).
func TestCacheTTLRemainingHeaderHitMiss(t *testing.T) {
	origin := newCountingOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "body")
	})
	cfg := `test.local {
	cache { ram 64MiB }
	upstream backend { to %s }
	cache_key method host path
	cache_ttl default ttl 60s
	header +cache_status X-Cache
	header +cache_age X-Age
	header +cache_ttl_remaining X-TTL
}
`
	clk := newFakeClock()
	h, _ := buildHandler(t, clk, cfg, origin.srv.URL)

	// MISS: no stored object → header absent.
	miss := do(h, "GET", "http://test.local/page", nil)
	if got := miss.Header().Get("X-Cache"); got != "MISS" {
		t.Fatalf("X-Cache = %q, want MISS", got)
	}
	if got := miss.Header().Get("X-TTL"); got != "" {
		t.Fatalf("MISS X-TTL = %q, want absent", got)
	}

	// Advance 10s within the 60s TTL window, then HIT.
	clk.advance(10_000_000_000) // 10s in ns
	hit := do(h, "GET", "http://test.local/page", nil)
	if got := hit.Header().Get("X-Cache"); got != "HIT" {
		t.Fatalf("X-Cache = %q, want HIT", got)
	}
	remStr := hit.Header().Get("X-TTL")
	rem, err := strconv.ParseInt(remStr, 10, 64)
	if err != nil {
		t.Fatalf("HIT X-TTL = %q, want bare integer: %v", remStr, err)
	}
	if rem != 50 {
		t.Fatalf("HIT X-TTL = %d, want 50 (60s TTL − 10s elapsed)", rem)
	}
	// X-Age + X-TTL == the assigned TTL: the two tokens are complements.
	age, _ := strconv.ParseInt(hit.Header().Get("X-Age"), 10, 64)
	if age+rem != 60 {
		t.Fatalf("X-Age(%d) + X-TTL(%d) = %d, want 60 (assigned TTL)", age, rem, age+rem)
	}
}

// TestCacheTTLRemainingFlooredAtZeroOnStale covers a stale-in-grace HIT: past the
// fresh TTL but within grace, the remaining fresh TTL floors at 0 (never negative).
func TestCacheTTLRemainingFlooredAtZeroOnStale(t *testing.T) {
	origin := newCountingOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "body")
	})
	cfg := `test.local {
	cache { ram 64MiB }
	upstream backend { to %s }
	cache_key method host path
	cache_ttl default ttl 10s grace 1h
	header +cache_status X-Cache
	header +cache_ttl_remaining X-TTL
}
`
	clk := newFakeClock()
	h, _ := buildHandler(t, clk, cfg, origin.srv.URL)

	do(h, "GET", "http://test.local/page", nil) // warm at t0
	clk.advance(30_000_000_000)                 // 30s: past the 10s TTL, within the 1h grace
	hit := do(h, "GET", "http://test.local/page", nil)
	if got := hit.Header().Get("X-Cache"); got != "HIT-STALE" {
		t.Fatalf("X-Cache = %q, want HIT-STALE", got)
	}
	if got := hit.Header().Get("X-TTL"); got != "0" {
		t.Fatalf("stale X-TTL = %q, want 0 (floored, never negative)", got)
	}
}

// TestCacheTTLRemainingAbsentByDefault covers the zero-cost default: no directive →
// no header even on a HIT.
func TestCacheTTLRemainingAbsentByDefault(t *testing.T) {
	origin := newCountingOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "body")
	})
	cfg := `test.local {
	cache { ram 64MiB }
	upstream backend { to %s }
	cache_ttl default ttl 60s
	header +cache_status X-Cache
}
`
	h, _ := buildHandler(t, nil, cfg, origin.srv.URL)
	do(h, "GET", "http://test.local/page", nil) // warm cache
	hit := do(h, "GET", "http://test.local/page", nil)
	if got := hit.Header().Get("X-Cache"); got != "HIT" {
		t.Fatalf("X-Cache = %q, want HIT", got)
	}
	if got := hit.Header().Get("X-TTL"); got != "" {
		t.Fatalf("X-TTL = %q, want absent (no directive)", got)
	}
}

// TestCacheTTLRemainingOnPass covers that +cache_ttl_remaining is absent on a pass
// request (no stored object for a pass).
func TestCacheTTLRemainingOnPass(t *testing.T) {
	origin := newCountingOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "body")
	})
	cfg := `test.local {
	cache { ram 64MiB }
	upstream backend { to %s }
	pass method POST
	cache_key method host path
	cache_ttl default ttl 60s
	header +cache_ttl_remaining X-TTL
}
`
	h, _ := buildHandler(t, nil, cfg, origin.srv.URL)
	rec := do(h, "POST", "http://test.local/page", nil)
	if got := rec.Header().Get("X-TTL"); got != "" {
		t.Fatalf("pass X-TTL = %q, want absent", got)
	}
}
