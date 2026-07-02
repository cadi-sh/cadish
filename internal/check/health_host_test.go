package check

import "testing"

// CAD-44: an active `health … expect` probe against an IP-literal `to` with no Host
// source sends Host: <ip>; a name-based-vhost origin then answers 421/502, the probe
// never passes, and the backend starts DOWN. `cadish check` warns (health-probe-no-host).

func checkOne(t *testing.T, src string) map[string]int {
	t.Helper()
	r, err := CheckSource("Cadishfile", []byte(src))
	if err != nil {
		t.Fatalf("CheckSource: %v", err)
	}
	return codes(r)
}

func TestHealthProbeNoHostWarns(t *testing.T) {
	src := "example.com {\n" +
		"  upstream app {\n" +
		"    to https://203.0.113.11:443\n" +
		"    health GET / expect 200 interval 5s\n" +
		"  }\n" +
		"  cache_ttl default ttl 1m\n" +
		"}\n"
	if n := checkOne(t, src)["health-probe-no-host"]; n != 1 {
		t.Fatalf("got %d health-probe-no-host diagnostics, want 1", n)
	}
}

// Each real Host source silences the warning.
func TestHealthProbeHostSourcesSuppressWarning(t *testing.T) {
	cases := []struct {
		name  string
		lines string
	}{
		{"host-token", "    health GET / expect 200 host app.example.com interval 5s\n"},
		{"host-header-fixed", "    health GET / expect 200 interval 5s\n    host_header app.example.com\n"},
		{"sni", "    health GET / expect 200 interval 5s\n    sni app.example.com\n"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			src := "example.com {\n" +
				"  upstream app {\n" +
				"    to https://203.0.113.11:443\n" +
				c.lines +
				"  }\n" +
				"  cache_ttl default ttl 1m\n" +
				"}\n"
			if n := checkOne(t, src)["health-probe-no-host"]; n != 0 {
				t.Fatalf("%s: got %d health-probe-no-host diagnostics, want 0", c.name, n)
			}
		})
	}
}

// `host_header preserve` (and `origin`) do NOT name a vhost — they forward the
// (absent) client Host or the `to` host, both of which are the IP — so the warning
// still fires.
func TestHealthProbeHostHeaderPreserveStillWarns(t *testing.T) {
	src := "example.com {\n" +
		"  upstream app {\n" +
		"    to https://203.0.113.11:443\n" +
		"    health GET / expect 200 interval 5s\n" +
		"    host_header preserve\n" +
		"  }\n" +
		"  cache_ttl default ttl 1m\n" +
		"}\n"
	if n := checkOne(t, src)["health-probe-no-host"]; n != 1 {
		t.Fatalf("got %d health-probe-no-host diagnostics, want 1", n)
	}
}

// A DNS-name `to` is not an IP literal, so the probe's default Host is already a
// vhost name — no warning.
func TestHealthProbeNameBackendNoWarn(t *testing.T) {
	src := "example.com {\n" +
		"  upstream app {\n" +
		"    to https://origin.internal:443\n" +
		"    health GET / expect 200 interval 5s\n" +
		"  }\n" +
		"  cache_ttl default ttl 1m\n" +
		"}\n"
	if n := checkOne(t, src)["health-probe-no-host"]; n != 0 {
		t.Fatalf("got %d health-probe-no-host diagnostics, want 0", n)
	}
}

// The reserved warm-readiness probe (/.cadish/readyz) is intercepted before site
// selection and answered Host-agnostically, so it works without a host — no warning
// even against an IP-literal backend.
func TestHealthProbeReadyzEscapeHatchNoWarn(t *testing.T) {
	src := "example.com {\n" +
		"  upstream app {\n" +
		"    to https://203.0.113.11:443\n" +
		"    health GET /.cadish/readyz expect 200 interval 5s\n" +
		"  }\n" +
		"  cache_ttl default ttl 1m\n" +
		"}\n"
	if n := checkOne(t, src)["health-probe-no-host"]; n != 0 {
		t.Fatalf("got %d health-probe-no-host diagnostics, want 0", n)
	}
}
