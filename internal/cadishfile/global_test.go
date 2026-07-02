package cadishfile

import (
	"strings"
	"testing"
)

// parseForGlobal parses src and fails the test on a parse error.
func parseForGlobal(t *testing.T, src string) *File {
	t.Helper()
	f, err := Parse("t.cadish", []byte(src))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	return f
}

// TestUnconsumedGlobalDirectives_TrustProxyTrap is the CAD-62 regression: a global
// `trust_proxy` is dead config (trust_proxy is site-level) and must be reported with the
// site-level "move it into each site block" hint.
func TestUnconsumedGlobalDirectives_TrustProxyTrap(t *testing.T) {
	f := parseForGlobal(t, "{\n  trust_proxy 173.245.48.0/20 103.21.244.0/22\n}\nexample.com {\n  cache_ttl default ttl 60s\n}\n")
	issues := UnconsumedGlobalDirectives(f)
	if len(issues) != 1 {
		t.Fatalf("got %d issues, want 1: %+v", len(issues), issues)
	}
	if issues[0].Name != "trust_proxy" {
		t.Fatalf("issue name = %q, want trust_proxy", issues[0].Name)
	}
	if !issues[0].SiteLevel {
		t.Errorf("trust_proxy must be flagged SiteLevel (it is a known site-level directive)")
	}
	if m := issues[0].Message(); !strings.Contains(m, "site-level directive") || !strings.Contains(m, "trust_proxy") {
		t.Errorf("message must name trust_proxy as a site-level directive; got %q", m)
	}
	if issues[0].Pos.Line == 0 {
		t.Errorf("issue must carry a source position, got zero Pos")
	}
}

// TestUnconsumedGlobalDirectives_AllConsumedClean: a global block containing every
// consumed directive (the full allowlist) produces NO issues, and their inner
// sub-directives are never mistaken for top-level unconsumed directives.
func TestUnconsumedGlobalDirectives_AllConsumedClean(t *testing.T) {
	src := "{\n" +
		"  server { maxconn 100 }\n" +
		"  admin { auth_token secret metrics }\n" +
		"  access_log off\n" +
		"  strict_host\n" +
		"  security { audit_log off }\n" +
		"  proxy_protocol { trust 10.0.0.0/8 }\n" +
		"}\nexample.com {\n  cache_ttl default ttl 60s\n}\n"
	f := parseForGlobal(t, src)
	if issues := UnconsumedGlobalDirectives(f); len(issues) != 0 {
		t.Fatalf("fully-consumed global block produced issues: %+v", issues)
	}
}

// TestUnconsumedGlobalDirectives_UnknownKeyword: a stray unrecognized keyword in the
// global block is flagged, but NOT as a site-level directive (generic hint).
func TestUnconsumedGlobalDirectives_UnknownKeyword(t *testing.T) {
	f := parseForGlobal(t, "{\n  florble on\n}\nexample.com {\n  cache_ttl default ttl 60s\n}\n")
	issues := UnconsumedGlobalDirectives(f)
	if len(issues) != 1 || issues[0].Name != "florble" {
		t.Fatalf("got %+v, want one issue for florble", issues)
	}
	if issues[0].SiteLevel {
		t.Errorf("an unknown keyword must not be flagged SiteLevel")
	}
	if m := issues[0].Message(); !strings.Contains(m, "not a recognized global option") {
		t.Errorf("unknown keyword message wrong: %q", m)
	}
}

// TestUnconsumedGlobalDirectives_NoGlobalBlock: absent a global block there is nothing
// to flag.
func TestUnconsumedGlobalDirectives_NoGlobalBlock(t *testing.T) {
	f := parseForGlobal(t, "example.com {\n  trust_proxy 10.0.0.0/8\n  cache_ttl default ttl 60s\n}\n")
	if issues := UnconsumedGlobalDirectives(f); len(issues) != 0 {
		t.Fatalf("a site-body trust_proxy is legitimate; got %+v", issues)
	}
}

// TestUnconsumedGlobalDirectives_ImportSkipped: a bare `import` in the global block is a
// documented no-op handled elsewhere, not flagged here.
func TestUnconsumedGlobalDirectives_ImportSkipped(t *testing.T) {
	f := parseForGlobal(t, "{\n  import shared.cadish\n}\nexample.com {\n  cache_ttl default ttl 60s\n}\n")
	if issues := UnconsumedGlobalDirectives(f); len(issues) != 0 {
		t.Fatalf("import must be skipped; got %+v", issues)
	}
}

// TestGlobalBlockDirectives_AllKnown: every allowlisted directive is also a registered
// directive keyword (DefaultDirectives), so it parses cleanly and is never itself flagged
// unknown.
func TestGlobalBlockDirectives_AllKnown(t *testing.T) {
	known := map[string]bool{}
	for _, d := range DefaultDirectives {
		known[d] = true
	}
	for name := range GlobalBlockDirectives {
		if !known[name] {
			t.Errorf("global-block directive %q is not in DefaultDirectives", name)
		}
	}
}
