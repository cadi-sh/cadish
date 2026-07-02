package cli

import (
	"strings"
	"testing"

	"github.com/cadi-sh/cadish/internal/check"
	"github.com/cadi-sh/cadish/internal/config"
)

// TestGlobalDirectiveCheckRunParity pins the CAD-62 check≡run invariant: for the exact
// production trap (a global-block `trust_proxy`), `cadish check` and `cadish run` (config
// load) surface the SAME warning text — because both are driven by the single shared
// detector cadishfile.UnconsumedGlobalDirectives. Neither path rejects the config (it
// loads / checks clean at the error level); both warn.
func TestGlobalDirectiveCheckRunParity(t *testing.T) {
	src := "{\n  trust_proxy 173.245.48.0/20 103.21.244.0/22\n}\nexample.com {\n  upstream app { to http://127.0.0.1:8080 }\n  cache_ttl default ttl 60s\n}\n"

	// run path
	cfg, err := config.LoadString("parity.cadish", src)
	if err != nil {
		t.Fatalf("run/load must not reject the config: %v", err)
	}
	defer cfg.Close()
	if len(cfg.GlobalDirectiveWarnings) != 1 {
		t.Fatalf("run: want 1 global-directive warning, got %v", cfg.GlobalDirectiveWarnings)
	}
	runWarn := cfg.GlobalDirectiveWarnings[0]

	// check path
	rep, err := check.CheckSource("parity.cadish", []byte(src))
	if err != nil {
		t.Fatalf("check: %v", err)
	}
	var checkMsg string
	for _, d := range rep.Diagnostics {
		if d.Code == "unconsumed-global-directive" {
			checkMsg = d.Message
		}
	}
	if checkMsg == "" {
		t.Fatalf("check produced no unconsumed-global-directive diagnostic: %+v", rep.Diagnostics)
	}

	// The run warning is "pos: MESSAGE"; the check diagnostic carries MESSAGE (pos is a
	// separate field). Parity = the check message is the tail of the run warning.
	if !strings.HasSuffix(runWarn, checkMsg) {
		t.Errorf("check≡run message drift:\n run:   %q\n check: %q", runWarn, checkMsg)
	}
	if !strings.Contains(checkMsg, "trust_proxy") || !strings.Contains(checkMsg, "site-level directive") {
		t.Errorf("shared message lost the site-level hint: %q", checkMsg)
	}
}
