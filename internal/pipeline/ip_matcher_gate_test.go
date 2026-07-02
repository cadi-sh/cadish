package pipeline

import "testing"

// TestUsesIPMatcher_OutsideSecurityGate verifies the fail-open guard: an `ip`
// matcher referenced from a NON-security scope (`respond @banned 403`, with no
// allow/deny/rate_limit rule) reports UsesIPMatcher()==true even though the site
// does NOT use the security gate. Without this, the server never resolves
// RealClientIP and the `ip` matcher silently evaluates false (a banned IP served).
func TestUsesIPMatcher_OutsideSecurityGate(t *testing.T) {
	p := compileSrc(t, `example.com {
	@banned ip 6.6.6.6/32
	respond @banned 403
	cache_ttl default ttl 60s
}
`)
	if p.UsesSecurityGate() {
		t.Fatal("a respond-only site has no allow/deny/rate_limit rule; UsesSecurityGate must be false")
	}
	if !p.UsesIPMatcher() {
		t.Fatal("an `ip` matcher used by a respond scope must make UsesIPMatcher() true (fail-open fix)")
	}
}

// TestUsesIPMatcher_SecurityScopeStillTrue verifies the predicate also reports true
// for the ordinary `deny @banned` case (an ip matcher inside the security gate).
func TestUsesIPMatcher_SecurityScopeStillTrue(t *testing.T) {
	p := compileSrc(t, `example.com {
	@banned ip 6.6.6.6/32
	deny @banned
	cache_ttl default ttl 60s
}
`)
	if !p.UsesIPMatcher() {
		t.Fatal("an `ip` matcher inside the security gate must make UsesIPMatcher() true")
	}
}

// TestUsesIPMatcher_FalseWithNoIPMatcher verifies the fast path: a site with neither
// security rules nor any `ip` matcher reports BOTH predicates false, so the server
// never resolves RealClientIP (no per-request cost on the common path).
func TestUsesIPMatcher_FalseWithNoIPMatcher(t *testing.T) {
	p := compileSrc(t, `example.com {
	@api path /api/*
	respond @api 200
	cache_ttl default ttl 60s
}
`)
	if p.UsesSecurityGate() {
		t.Fatal("no security rule configured; UsesSecurityGate must be false")
	}
	if p.UsesIPMatcher() {
		t.Fatal("no `ip` matcher anywhere; UsesIPMatcher must be false (fast path must pay nothing)")
	}
}
