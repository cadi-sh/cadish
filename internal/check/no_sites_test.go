package check

import (
	"strings"
	"testing"
)

// TestCheckRejectsNoSites guards the F6 pre-flight-gate fix: a config that defines
// ZERO sites (a global-only block, or an empty file) must FAIL `cadish check` with the
// SAME "config defines no sites" error `cadish run` (config.Load) produces. Before the
// fix, validateStructure looped zero sites and returned nil, so check exited 0 while run
// exited 1 — a check↔run divergence that violated the documented pre-flight invariant.
func TestCheckRejectsNoSites(t *testing.T) {
	cases := []struct {
		name string
		src  string
	}{
		{"global-only", "{\n  server { maxconn 5 }\n}\n"},
		{"empty-file", ""},
		{"whitespace-only", "\n\n   \n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rep, err := CheckSource("Cadishfile", []byte(tc.src))
			if err != nil {
				t.Fatalf("CheckSource parse error: %v", err)
			}
			d, found := findDiag(rep, "build-error")
			if !found {
				t.Fatalf("expected a build-error diagnostic for a site-less config, got none; report=%+v", rep)
			}
			if d.Severity != SevError {
				t.Errorf("build-error severity = %q, want %q", d.Severity, SevError)
			}
			if !strings.Contains(d.Message, "config defines no sites") {
				t.Errorf("build-error message %q must contain %q (matching what run prints)", d.Message, "config defines no sites")
			}
			if rep.ExitCode(false) != 1 {
				t.Errorf("ExitCode = 0, want 1 for a site-less config (check must reject what run rejects)")
			}
		})
	}
}

// TestCheckRejectsNoSitesSandboxed: the admin playground (sandboxed path) enforces the
// same no-sites rejection — its buffers are also validated against `cadish run`
// semantics (AllowNoSites=false). The ingress/gateway controllers never route through
// this path (they use config.Load with AllowNoSites=true), so their legitimate no-sites
// base stays exempt.
func TestCheckRejectsNoSitesSandboxed(t *testing.T) {
	rep, err := CheckSourceSandboxed("Cadishfile", []byte("{\n  server { maxconn 5 }\n}\n"))
	if err != nil {
		t.Fatalf("CheckSourceSandboxed parse error: %v", err)
	}
	if _, found := findDiag(rep, "build-error"); !found {
		t.Fatalf("sandboxed check did not surface the no-sites build-error; report=%+v", rep)
	}
	if rep.ExitCode(false) != 1 {
		t.Errorf("ExitCode = 0, want 1 for a site-less config")
	}
}
