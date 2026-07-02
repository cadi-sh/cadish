package check

import "testing"

// An unknown DNS provider is a hard error (cadish run refuses to start).
func TestTLSDNSProviderUnknownErrors(t *testing.T) {
	src := []byte("example.com {\n" +
		"  tls { acme ops@example.com; dns_provider route53 {$TOK} }\n" +
		"  upstream a { to http://127.0.0.1:8080 }\n" +
		"}\n")
	r, err := CheckSource("Cadishfile", src)
	if err != nil {
		t.Fatalf("CheckSource: %v", err)
	}
	if n := codes(r)["tls-dns-provider-unknown"]; n != 1 {
		t.Fatalf("got %d tls-dns-provider-unknown, want 1; diags=%+v", n, r.Diagnostics)
	}
}

// A cloudflare provider with no token argument at all is a hard error.
func TestTLSDNSProviderNoTokenErrors(t *testing.T) {
	src := []byte("example.com {\n" +
		"  tls { acme ops@example.com; dns_provider cloudflare }\n" +
		"  upstream a { to http://127.0.0.1:8080 }\n" +
		"}\n")
	r, err := CheckSource("Cadishfile", src)
	if err != nil {
		t.Fatalf("CheckSource: %v", err)
	}
	if n := codes(r)["tls-dns-provider-no-token"]; n != 1 {
		t.Fatalf("got %d tls-dns-provider-no-token, want 1; diags=%+v", n, r.Diagnostics)
	}
}

// A valid cloudflare provider (env-placeholder token, present at check time) on a
// wildcard site is clean: no unknown/no-token error. On-demand wildcard (no provider)
// is intentionally NOT flagged, so the valid case must be error-free either way.
func TestTLSDNSProviderValidNoError(t *testing.T) {
	src := []byte("example.com, *.example.com {\n" +
		"  tls { acme ops@example.com; dns_provider cloudflare {$CF_API_TOKEN} }\n" +
		"  upstream a { to http://127.0.0.1:8080 }\n" +
		"}\n")
	r, err := CheckSource("Cadishfile", src)
	if err != nil {
		t.Fatalf("CheckSource: %v", err)
	}
	c := codes(r)
	if c["tls-dns-provider-unknown"] != 0 || c["tls-dns-provider-no-token"] != 0 {
		t.Fatalf("valid provider flagged: %+v", r.Diagnostics)
	}
}

// A plain wildcard ACME host with NO DNS provider (on-demand per-subdomain, a supported
// mode) must NOT raise any dns-provider error — it is not a misconfiguration.
func TestTLSWildcardNoDNSProviderClean(t *testing.T) {
	src := []byte("example.com, *.example.com {\n" +
		"  tls acme ops@example.com\n" +
		"  upstream a { to http://127.0.0.1:8080 }\n" +
		"}\n")
	r, err := CheckSource("Cadishfile", src)
	if err != nil {
		t.Fatalf("CheckSource: %v", err)
	}
	c := codes(r)
	if c["tls-dns-provider-unknown"] != 0 || c["tls-dns-provider-no-token"] != 0 {
		t.Fatalf("on-demand wildcard wrongly flagged: %+v", r.Diagnostics)
	}
}
