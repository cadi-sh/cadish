package config

import (
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/cadi-sh/cadish/internal/cadishfile"
)

// globalConsumerRe captures the directive keyword a consumer selects out of the leading
// global-options block: a `range f.Global.Body` loop followed (within a small window) by
// a `d.Name == "NAME"` comparison. The 6 *FromFile constructors all use this idiom.
var globalConsumerRe = regexp.MustCompile(`(?s)range f\.Global\.Body.{0,220}?d\.Name == "([a-z_]+)"`)

// TestGlobalBlockConsumerGuard is the CAD-62 anti-drift guard. It scans the config
// package source for every consumer of f.Global.Body and asserts the directive keyword
// it reads is in the authoritative allowlist (cadishfile.GlobalBlockDirectives). If a
// future consumer reads a NEW global directive without adding it to the allowlist, that
// directive would be silently flagged "dead" by `cadish check` / `cadish run` — this
// test fails first, forcing the allowlist update. It is the machine-checkable half of
// the "leave a comment on each consumer pointing at the allowlist" contract.
func TestGlobalBlockConsumerGuard(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("read config dir: %v", err)
	}
	found := map[string]string{} // directive -> file where consumed
	for _, e := range entries {
		name := e.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		src, err := os.ReadFile(name)
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		for _, m := range globalConsumerRe.FindAllStringSubmatch(string(src), -1) {
			found[m[1]] = name
		}
	}
	if len(found) == 0 {
		t.Fatal("guard found no f.Global.Body consumers — the scan regex likely no longer matches the consumer idiom; update it")
	}
	for dir, file := range found {
		if !cadishfile.IsGlobalBlockDirective(dir) {
			t.Errorf("%s consumes global-block directive %q from f.Global.Body, but it is NOT in cadishfile.GlobalBlockDirectives (the allowlist) — add it, or `cadish check`/`cadish run` will wrongly flag it dead (CAD-62)", file, dir)
		}
	}
	// Every allowlisted directive should have a real consumer (no stale entries).
	for dir := range cadishfile.GlobalBlockDirectives {
		if _, ok := found[dir]; !ok {
			t.Errorf("allowlisted global directive %q has no f.Global.Body consumer in the config package — remove the stale allowlist entry or the consumer regressed", dir)
		}
	}
}

// TestLoadWarnsOnGlobalTrustProxy is the run-time (config-load) half of the CAD-62 fix:
// loading a config with a global `trust_proxy` populates GlobalDirectiveWarnings with the
// site-level hint — the SAME message `cadish check` emits (check≡run parity), surfaced by
// `cadish run` as a log.Warn line. The config still loads (warning, not error).
func TestLoadWarnsOnGlobalTrustProxy(t *testing.T) {
	src := "{\n  trust_proxy 173.245.48.0/20 103.21.244.0/22\n}\nexample.com {\n  upstream app { to http://127.0.0.1:8080 }\n  cache_ttl default ttl 60s\n}\n"
	cfg, err := LoadString("t.cadish", src)
	if err != nil {
		t.Fatalf("config must still LOAD (the global trust_proxy is a warning, not an error): %v", err)
	}
	defer cfg.Close()
	if len(cfg.GlobalDirectiveWarnings) != 1 {
		t.Fatalf("want one global-directive warning, got %v", cfg.GlobalDirectiveWarnings)
	}
	w := cfg.GlobalDirectiveWarnings[0]
	if !strings.Contains(w, "trust_proxy") || !strings.Contains(w, "site-level directive") {
		t.Errorf("warning must name trust_proxy as a site-level directive; got %q", w)
	}
	if !strings.Contains(w, "t.cadish:2:") {
		t.Errorf("warning must carry the source position (line 2); got %q", w)
	}
}

// TestLoadCleanConfigNoGlobalWarnings: a config whose global block holds only consumed
// directives loads with no global-directive warnings.
func TestLoadCleanConfigNoGlobalWarnings(t *testing.T) {
	src := "{\n  strict_host\n  access_log off\n}\nexample.com {\n  upstream app { to http://127.0.0.1:8080 }\n  cache_ttl default ttl 60s\n}\n"
	cfg, err := LoadString("t.cadish", src)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	defer cfg.Close()
	if len(cfg.GlobalDirectiveWarnings) != 0 {
		t.Fatalf("clean config produced global-directive warnings: %v", cfg.GlobalDirectiveWarnings)
	}
}
