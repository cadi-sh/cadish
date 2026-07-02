package check

import (
	"strings"
	"testing"
)

// diagWithCode returns the first diagnostic (file-level) with the given code.
func diagWithCode(rep *Report, code string) (Diagnostic, bool) {
	for _, d := range rep.Diagnostics {
		if d.Code == code {
			return d, true
		}
	}
	return Diagnostic{}, false
}

// TestGlobalTrustProxyWarns is the exact CAD-62 trap: a global-block `trust_proxy` is
// dead config (trust_proxy is site-level) — `cadish check` must WARN with the
// site-level "move it into each site block" hint, and it must become an ERROR under
// -strict.
func TestGlobalTrustProxyWarns(t *testing.T) {
	src := "{\n  trust_proxy 173.245.48.0/20 103.21.244.0/22\n}\nexample.com {\n  upstream app { to http://127.0.0.1:8080 }\n}\n"
	rep, err := CheckSource("t.cadish", []byte(src))
	if err != nil {
		t.Fatal(err)
	}
	if codes(rep)["unconsumed-global-directive"] != 1 {
		t.Fatalf("want one unconsumed-global-directive warning, got %+v", rep.Diagnostics)
	}
	d, ok := diagWithCode(rep, "unconsumed-global-directive")
	if !ok {
		t.Fatal("no unconsumed-global-directive diagnostic")
	}
	if d.Severity != SevWarning {
		t.Errorf("severity = %v, want SevWarning (non-strict)", d.Severity)
	}
	if !strings.Contains(d.Message, "trust_proxy") || !strings.Contains(d.Message, "site-level directive") {
		t.Errorf("message must name trust_proxy as a site-level directive; got %q", d.Message)
	}
	if !strings.Contains(d.Message, "move it into each site") {
		t.Errorf("message must give the move-into-site hint; got %q", d.Message)
	}
	// Non-strict: a warning does not fail; -strict elevates it to a failure.
	if rep.ExitCode(false) != 0 {
		t.Errorf("non-strict ExitCode = %d, want 0 (warning only)", rep.ExitCode(false))
	}
	if rep.ExitCode(true) == 0 {
		t.Errorf("strict ExitCode = 0, want non-zero (a global-block footgun must fail -strict)")
	}
}

// TestGlobalUnknownKeywordWarns: a stray unrecognized keyword in the global block is
// flagged with the generic (non-site-level) wording.
func TestGlobalUnknownKeywordWarns(t *testing.T) {
	src := "{\n  florble on\n}\nexample.com {\n  upstream app { to http://127.0.0.1:8080 }\n}\n"
	rep, err := CheckSource("t.cadish", []byte(src))
	if err != nil {
		t.Fatal(err)
	}
	d, ok := diagWithCode(rep, "unconsumed-global-directive")
	if !ok {
		t.Fatalf("want an unconsumed-global-directive warning, got %+v", rep.Diagnostics)
	}
	if !strings.Contains(d.Message, "not a recognized global option") {
		t.Errorf("unknown keyword message wrong: %q", d.Message)
	}
}

// TestConsumedGlobalBlockClean: a global block full of consumed directives (and their
// inner sub-directives) produces NO unconsumed-global-directive warnings.
func TestConsumedGlobalBlockClean(t *testing.T) {
	src := "{\n" +
		"  server { maxconn 100 }\n" +
		"  admin {\n    auth_token secret\n    metrics\n  }\n" +
		"  access_log off\n" +
		"  strict_host\n" +
		"  security { audit_log off }\n" +
		"  proxy_protocol { trust 10.0.0.0/8 }\n" +
		"}\nexample.com {\n  upstream app { to http://127.0.0.1:8080 }\n}\n"
	rep, err := CheckSource("t.cadish", []byte(src))
	if err != nil {
		t.Fatal(err)
	}
	if n := codes(rep)["unconsumed-global-directive"]; n != 0 {
		t.Fatalf("consumed global block produced %d unconsumed warnings: %+v", n, rep.Diagnostics)
	}
	if rep.ExitCode(true) != 0 {
		t.Errorf("strict ExitCode = %d, want 0 for a fully-consumed global block", rep.ExitCode(true))
	}
}

// TestSiteBodyTrustProxyNotFlagged: a trust_proxy in a SITE body (its legitimate home)
// is never flagged by this rule.
func TestSiteBodyTrustProxyNotFlagged(t *testing.T) {
	src := "example.com {\n  trust_proxy 10.0.0.0/8\n  upstream app { to http://127.0.0.1:8080 }\n}\n"
	rep, err := CheckSource("t.cadish", []byte(src))
	if err != nil {
		t.Fatal(err)
	}
	if n := codes(rep)["unconsumed-global-directive"]; n != 0 {
		t.Fatalf("site-body trust_proxy wrongly flagged: %+v", rep.Diagnostics)
	}
}
