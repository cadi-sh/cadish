package server

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// TestIPMatcherOutsideSecurityGate_Fires is the exact fail-open repro: an `ip`
// matcher used from a NON-security scope (`respond @banned 403`) on a site with NO
// allow/deny/rate_limit rule. Before the fix the server resolved RealClientIP only
// behind UsesSecurityGate(), so the matcher read a zero Addr and silently evaluated
// false — the banned IP was served (fail-open). The gate now also resolves the real
// client IP when UsesIPMatcher() is true, so the banned IP gets 403 and everyone
// else gets 200.
func TestIPMatcherOutsideSecurityGate_Fires(t *testing.T) {
	origin := newCountingOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})
	h, _ := buildHandler(t, nil, `example.com {
	upstream backend { to %s }
	@banned ip 6.6.6.6/32
	respond @banned 403
	cache_ttl default ttl 60s
}
`, origin.srv.URL)

	get := func(remoteAddr string) int {
		req := httptest.NewRequest(http.MethodGet, "http://example.com/page", nil)
		req.Host = "example.com"
		req.RemoteAddr = remoteAddr
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code
	}

	if code := get("6.6.6.6:40000"); code != http.StatusForbidden {
		t.Errorf("banned IP 6.6.6.6: status = %d, want 403 (ip matcher must fire outside the security gate)", code)
	}
	if code := get("1.2.3.4:40000"); code != http.StatusOK {
		t.Errorf("non-banned IP 1.2.3.4: status = %d, want 200", code)
	}
}
