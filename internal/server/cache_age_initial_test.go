package server

import (
	"io"
	"net/http"
	"testing"
	"time"
)

// cfgAgeInitial is a minimal cacheable site that surfaces the standard Age header on a
// HIT (serveFromCache sets it) plus the +cache_age debug header (which must track it).
const cfgAgeInitial = `test.local {
	cache { ram 64MiB }
	upstream backend { to %s }
	cache_key method host path
	cache_ttl default ttl 60s
	header +cache_status X-Cache
	header +cache_age X-Cache-Age
}
`

// TestHitAgeFoldsOriginAge is the F1 regression guard (RFC 9111 §4.2.3): when the
// origin is itself a cache/CDN and sends `Age: 100`, a later cadish HIT must emit the
// COMBINED age (100 + cadish's residence time), not restart the clock from zero. Before
// the fix the HIT emitted only the residence time (5), so a downstream shared cache
// under-counted the age and an Age regression (100→5) appeared across MISS→HIT.
func TestHitAgeFoldsOriginAge(t *testing.T) {
	clk := newFakeClock()
	origin := newCountingOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Age", "100") // origin is a cache tier: object already 100s old
		_, _ = io.WriteString(w, "body")
	})
	h, _ := buildHandler(t, clk, cfgAgeInitial, origin.srv.URL)

	// MISS warms the cache; store captures corrected_initial_age = 100s.
	miss := do(h, "GET", "http://test.local/page", nil)
	if got := miss.Header().Get("X-Cache"); got != "MISS" {
		t.Fatalf("X-Cache = %q, want MISS", got)
	}

	clk.advance(5 * time.Second) // 5s of residence in cadish

	hit := do(h, "GET", "http://test.local/page", nil)
	if got := hit.Header().Get("X-Cache"); got != "HIT" {
		t.Fatalf("X-Cache = %q, want HIT", got)
	}
	// Age = initialAge(100) + residence(5) = 105 (NOT 5, which was the bug).
	if got := hit.Header().Get("Age"); got != "105" {
		t.Fatalf("HIT Age = %q, want 105 (100 origin age + 5s residence); a bare 5 is the pre-fix bug", got)
	}
	// The +cache_age debug header must fold in the same initial age (parity with Age).
	if got := hit.Header().Get("X-Cache-Age"); got != "105" {
		t.Fatalf("HIT X-Cache-Age = %q, want 105 (must track the standard Age header)", got)
	}
}

// TestHitAgeNoOriginAge pins the back-compat path: an origin that sends NO Age header
// (and no past Date under the fake clock) yields Age == residence time exactly as before
// the change — the corrected initial age is 0, folded in as a no-op.
func TestHitAgeNoOriginAge(t *testing.T) {
	clk := newFakeClock()
	origin := newCountingOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "body")
	})
	h, _ := buildHandler(t, clk, cfgAgeInitial, origin.srv.URL)

	do(h, "GET", "http://test.local/page", nil) // MISS warms
	clk.advance(7 * time.Second)

	hit := do(h, "GET", "http://test.local/page", nil)
	if got := hit.Header().Get("X-Cache"); got != "HIT" {
		t.Fatalf("X-Cache = %q, want HIT", got)
	}
	// initialAge == 0 → Age == residence (7), identical to pre-fix behavior.
	if got := hit.Header().Get("Age"); got != "7" {
		t.Fatalf("HIT Age = %q, want 7 (no origin age → residence only)", got)
	}
}

// TestHitAgeApparentAge covers the apparent-age term of §4.2.3: when the origin sends no
// Age header but a `Date` in the PAST, apparent_age = storedAt − Date folds into the
// emitted HIT Age. The Date is set relative to the fake clock's store instant so the
// computation is deterministic (the origin's auto-set real-wall-clock Date would be in
// the FUTURE relative to the fake clock and clamp to 0, which is why we set it explicitly).
func TestHitAgeApparentAge(t *testing.T) {
	clk := newFakeClock()
	// The MISS is served at the fake clock's base instant (no advance yet); make the
	// origin Date 30s before that instant so apparent_age == 30s.
	pastDate := clk.now().Add(-30 * time.Second).UTC().Format(http.TimeFormat)
	origin := newCountingOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Date", pastDate) // net/http honors an explicit Date
		_, _ = io.WriteString(w, "body")
	})
	h, _ := buildHandler(t, clk, cfgAgeInitial, origin.srv.URL)

	do(h, "GET", "http://test.local/page", nil) // MISS warms; apparent_age = 30s
	clk.advance(5 * time.Second)

	hit := do(h, "GET", "http://test.local/page", nil)
	if got := hit.Header().Get("X-Cache"); got != "HIT" {
		t.Fatalf("X-Cache = %q, want HIT", got)
	}
	// Age = apparent_age(30) + residence(5) = 35.
	if got := hit.Header().Get("Age"); got != "35" {
		t.Fatalf("HIT Age = %q, want 35 (30 apparent + 5 residence)", got)
	}
}

// TestCorrectedInitialAgeUnit exercises the RFC 9111 §4.2.3 max(apparent, corrected)
// selection directly, independent of the serve path.
func TestCorrectedInitialAgeUnit(t *testing.T) {
	clk := newFakeClock()
	h := &Handler{now: clk.now}
	base := clk.now()

	cases := []struct {
		name  string
		date  string
		age   string
		delay time.Duration
		want  time.Duration
	}{
		{"no signals", "", "", 0, 0},
		{"age header only", "", "100", 0, 100 * time.Second},
		{"age + response delay", "", "100", 3 * time.Second, 103 * time.Second},
		{"apparent only (past date)", base.Add(-40 * time.Second).UTC().Format(http.TimeFormat), "", 0, 40 * time.Second},
		{"future date clamps to zero", base.Add(50 * time.Second).UTC().Format(http.TimeFormat), "", 0, 0},
		{"max picks the larger (age)", base.Add(-10 * time.Second).UTC().Format(http.TimeFormat), "100", 0, 100 * time.Second},
		{"max picks the larger (apparent)", base.Add(-200 * time.Second).UTC().Format(http.TimeFormat), "100", 0, 200 * time.Second},
		{"garbage age ignored", "", "notanumber", 0, 0},
		{"negative age ignored", "", "-5", 0, 0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			hdr := http.Header{}
			if c.date != "" {
				hdr.Set("Date", c.date)
			}
			if c.age != "" {
				hdr.Set("Age", c.age)
			}
			got := h.correctedInitialAge(hdr, c.delay)
			if got != c.want {
				t.Fatalf("correctedInitialAge = %v, want %v", got, c.want)
			}
		})
	}
}
