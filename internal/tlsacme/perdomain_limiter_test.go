package tlsacme

import (
	"crypto/tls"
	"fmt"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/acme/autocert"
)

// TestPerDomainLimiter verifies the per-registered-domain sub-cap: one registered domain's burst
// is admitted then refused, a DIFFERENT registered domain is metered independently (its own full
// budget), and the bucket refills at the slow steady rate. This is the bound that stops a
// random-SNI flood under a single wildcard (`*.example.com`) from burning that registered domain's
// ~50-certs/week Let's Encrypt budget.
func TestPerDomainLimiter(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	l := newPerDomainLimiter(func() time.Time { return now })

	// The full per-domain burst is admitted for example.com (across many distinct SNIs that all
	// share the same registered domain).
	for i := 0; i < perDomainCertBurst; i++ {
		host := fmt.Sprintf("rand-%d.example.com", i)
		if !l.allow(host) {
			t.Fatalf("per-domain burst token %d/%d should be admitted", i+1, perDomainCertBurst)
		}
	}
	// The next new order for the SAME registered domain (burst spent, no time elapsed) is refused.
	if l.allow("another.example.com") {
		t.Fatal("new order past the per-domain burst should be refused (per-domain flood guard)")
	}
	// A DIFFERENT registered domain is unaffected — it has its own full budget.
	if !l.allow("first.other.com") {
		t.Fatal("a different registered domain must have its own independent budget")
	}

	// After the slow per-domain refill interval, exactly one token returns for example.com.
	now = now.Add(time.Duration(3600/perDomainCertRefillPerHour) * time.Second)
	if !l.allow("refilled.example.com") {
		t.Fatal("one per-domain token should have refilled after the steady-rate interval")
	}
	if l.allow("refilled2.example.com") {
		t.Fatal("only one per-domain token should have refilled; the second is refused")
	}
}

// TestPerDomainCapViaGetCertificate drives the real GetCertificate gate: once one registered
// domain's per-domain budget is spent, a brand-new SNI under THAT domain is refused, while the
// GLOBAL budget is untouched (proving the refusal came from the per-domain cap, not the global
// one) and a DIFFERENT registered domain still has budget to issue. We assert isolation at the gate
// (not by driving autocert's manager, which a unit test must not take to the network — same
// approach as the other GetCertificate tests here).
func TestPerDomainCapViaGetCertificate(t *testing.T) {
	dir := t.TempDir()
	s := newAutocertSource(dir, "", autocert.HostWhitelist(), "", nil)

	// Spend example.com's per-domain budget directly (many SNIs, one registered domain).
	for s.perDomain.allow("drain.example.com") { //nolint:revive // drain to empty
	}

	// A brand-new SNI under the flooded registered domain is refused by the per-domain cap.
	_, err := s.GetCertificate(&tls.ClientHelloInfo{ServerName: "brand-new.example.com"})
	if err == nil || !strings.Contains(err.Error(), "per-registered-domain") {
		t.Fatalf("expected a per-registered-domain refusal for a flooded domain, got err=%v", err)
	}

	// The GLOBAL budget must be untouched — the refusal was the per-domain cap, not the global one.
	if !s.limiter.available() {
		t.Fatal("the global new-cert budget must be untouched by a per-domain refusal")
	}

	// A DIFFERENT registered domain still has its full per-domain budget to issue.
	if !s.perDomain.available("fresh.other.com") {
		t.Fatal("a different registered domain must still be able to issue on demand")
	}
}

// TestPerDomainMapBounded verifies the per-domain bucket map cannot grow without bound: feeding it
// far more distinct registered domains than maxTrackedDomains still leaves the map capped (idle
// entries are evicted), so tracking many domains can't itself leak memory.
func TestPerDomainMapBounded(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	l := newPerDomainLimiter(func() time.Time { return now })

	for i := 0; i < maxTrackedDomains+500; i++ {
		// Each iteration is a distinct registered domain (eTLD+1 = domN.com).
		l.allow(fmt.Sprintf("host.dom%d.com", i))
		now = now.Add(time.Second) // advance so lastSeen is strictly ordered for LRU eviction
	}
	if got := l.size(); got > maxTrackedDomains {
		t.Fatalf("per-domain map grew to %d entries; want <= %d (bounded)", got, maxTrackedDomains)
	}
}

// TestRegisteredDomain checks eTLD+1 extraction: sibling subdomains collapse to one registered
// domain (the LE metering unit), multi-label public suffixes are honored, and a host with no
// recognizable public suffix falls back to the raw host as a stable key.
func TestRegisteredDomain(t *testing.T) {
	cases := map[string]string{
		"a.b.example.com": "example.com",
		"c.example.com":   "example.com",
		"x.example.co.uk": "example.co.uk",
		"EXAMPLE.COM":     "example.com",
		"localhost":       "localhost", // no public suffix → raw-host fallback
	}
	for host, want := range cases {
		if got := registeredDomain(host); got != want {
			t.Errorf("registeredDomain(%q) = %q, want %q", host, got, want)
		}
	}
	// Sibling subdomains must map to the SAME registered domain (so they share one budget).
	if registeredDomain("a.b.example.com") != registeredDomain("c.example.com") {
		t.Fatal("sibling subdomains must share one registered-domain budget")
	}
}
