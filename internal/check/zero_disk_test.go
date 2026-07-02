package check

import (
	"testing"

	"github.com/cadi-sh/cadish/internal/cadishfile"
	"github.com/cadi-sh/cadish/internal/config"
)

// TestZeroDiskTierStorageRuleWarns: an explicit `cache { disk PATH 0 }` combined
// with a `storage … -> disk` rule routes those objects to a tier that can hold
// nothing (they fall back to RAM; anything over the per-object RAM cap is never
// cached). check must warn on the COMBINATION (CAD-13 / DISK0-WARN).
func TestZeroDiskTierStorageRuleWarns(t *testing.T) {
	src := "example.com {\n  upstream web { to http://127.0.0.1:8080 }\n  cache { disk /var/cache/cadish 0 }\n  storage default -> disk\n}\n"
	rep, err := CheckSource("c.cadish", []byte(src))
	if err != nil {
		t.Fatalf("CheckSource: %v", err)
	}
	found := false
	for _, d := range rep.Diagnostics {
		if d.Code == "zero-disk-tier" {
			found = true
			if d.Severity != SevWarning {
				t.Errorf("zero-disk-tier severity = %s, want warning", d.Severity)
			}
		}
	}
	if !found {
		t.Errorf("expected a zero-disk-tier warning; report diagnostics: %+v", rep.Diagnostics)
	}
}

// TestZeroDiskTierExtHintWarns: the CAD-13 literal case — a `cache { tier .ext ->
// disk }` placement hint while the disk budget is 0 (here by OMISSION: no `disk`
// line, and 0 is the default) must warn the same way.
func TestZeroDiskTierExtHintWarns(t *testing.T) {
	src := "example.com {\n  upstream web { to http://127.0.0.1:8080 }\n  cache { ram 256MiB\n tier .mp4 -> disk }\n}\n"
	rep, err := CheckSource("c.cadish", []byte(src))
	if err != nil {
		t.Fatalf("CheckSource: %v", err)
	}
	found := false
	for _, d := range rep.Diagnostics {
		if d.Code == "zero-disk-tier" {
			found = true
		}
	}
	if !found {
		t.Errorf("expected a zero-disk-tier warning for `tier -> disk` with no disk budget; report diagnostics: %+v", rep.Diagnostics)
	}
}

// TestZeroDiskAloneNoWarn: a zero disk budget WITHOUT anything routed to disk must
// NOT warn — 0 is the default whenever `disk` is omitted (every RAM-only site), so
// flagging it alone would be pure noise. A `storage … -> ram` rule must not count
// as a disk route either.
func TestZeroDiskAloneNoWarn(t *testing.T) {
	src := "example.com {\n  upstream web { to http://127.0.0.1:8080 }\n  cache { disk /var/cache/cadish 0 }\n  storage default -> ram\n}\n"
	rep, err := CheckSource("c.cadish", []byte(src))
	if err != nil {
		t.Fatalf("CheckSource: %v", err)
	}
	for _, d := range rep.Diagnostics {
		if d.Code == "zero-disk-tier" {
			t.Errorf("unexpected zero-disk-tier warning without a disk route: %+v", d)
		}
	}
}

// TestZeroDiskGlobalScopeNoWarn: a `cache { tier … -> disk }` in the GLOBAL options
// block is inert config — the runtime builds stores from SITE bodies only (config
// buildStore is per-site), so no store ever exists for the global scope and the
// runtime-semantics advice ("these objects fall back to RAM…") does not apply. The
// zero-disk-tier pairing must not fire on it.
func TestZeroDiskGlobalScopeNoWarn(t *testing.T) {
	src := "{\n  cache { tier .mp4 -> disk }\n}\nexample.com {\n  upstream web { to http://127.0.0.1:8080 }\n}\n"
	rep, err := CheckSource("c.cadish", []byte(src))
	if err != nil {
		t.Fatalf("CheckSource: %v", err)
	}
	for _, d := range rep.Diagnostics {
		if d.Code == "zero-disk-tier" {
			t.Errorf("unexpected zero-disk-tier warning for a global-scope cache block: %+v", d)
		}
	}
}

// TestZeroDiskTopLevelStrayNoWarn: a stray top-level `storage default -> disk`
// (outside any site, with sites present) is a runtime no-op — it is already flagged
// noop-top-level-statement, which is the accurate diagnosis. Piling the zero-disk-tier
// runtime advice on top would describe behavior that config never has.
func TestZeroDiskTopLevelStrayNoWarn(t *testing.T) {
	src := "storage default -> disk\nexample.com {\n  upstream web { to http://127.0.0.1:8080 }\n}\n"
	rep, err := CheckSource("c.cadish", []byte(src))
	if err != nil {
		t.Fatalf("CheckSource: %v", err)
	}
	noop := false
	for _, d := range rep.Diagnostics {
		if d.Code == "zero-disk-tier" {
			t.Errorf("unexpected zero-disk-tier warning for a stray top-level storage rule: %+v", d)
		}
		if d.Code == "noop-top-level-statement" {
			noop = true
		}
	}
	if !noop {
		t.Errorf("expected the noop-top-level-statement warning to still fire; report diagnostics: %+v", rep.Diagnostics)
	}
}

// TestZeroDiskSandboxedImportNoWarn: in the sandboxed (playground) path imports splice
// to NOTHING (load.go emits import-not-allowed instead of reading the fragment), so an
// imported cache block's disk budget is invisible — the pairing would fire spuriously.
// The import-not-allowed diagnostic already tells the user the analysis is partial, so
// zero-disk-tier must stay quiet.
func TestZeroDiskSandboxedImportNoWarn(t *testing.T) {
	src := "example.com {\n  upstream web { to http://127.0.0.1:8080 }\n  import cache-tiers.conf\n  storage default -> disk\n}\n"
	rep, err := CheckSourceSandboxed("c.cadish", []byte(src))
	if err != nil {
		t.Fatalf("CheckSourceSandboxed: %v", err)
	}
	notAllowed := false
	for _, d := range rep.Diagnostics {
		if d.Code == "zero-disk-tier" {
			t.Errorf("unexpected zero-disk-tier warning in a sandboxed body with an import (the budget may live in the fragment): %+v", d)
		}
		if d.Code == "import-not-allowed" {
			notAllowed = true
		}
	}
	if !notAllowed {
		t.Fatalf("expected the import-not-allowed diagnostic; report diagnostics: %+v", rep.Diagnostics)
	}
}

// TestZeroDiskSandboxedNoImportStillWarns: sandbox suppression is import-gated, not
// blanket — a self-contained sandboxed buffer whose zero budget and disk route are both
// visible must still warn.
func TestZeroDiskSandboxedNoImportStillWarns(t *testing.T) {
	src := "example.com {\n  upstream web { to http://127.0.0.1:8080 }\n  cache { disk /var/cache/cadish 0 }\n  storage default -> disk\n}\n"
	rep, err := CheckSourceSandboxed("c.cadish", []byte(src))
	if err != nil {
		t.Fatalf("CheckSourceSandboxed: %v", err)
	}
	found := false
	for _, d := range rep.Diagnostics {
		if d.Code == "zero-disk-tier" {
			found = true
		}
	}
	if !found {
		t.Errorf("expected a zero-disk-tier warning in a self-contained sandboxed body; report diagnostics: %+v", rep.Diagnostics)
	}
}

// TestZeroDiskMultiDiskLastWinsAgreesWithConfig: with two `disk` lines the effective
// budget is the LAST one (matching config's buildStore/parseCacheBlock). check now
// derives that budget from config.DiskBudgetFromNodes — the same source of truth — so
// the zero-disk-tier warning must fire iff config reports a 0 budget. This pins the two
// to the same last-wins semantics so they cannot drift (CAD-32 item 3).
func TestZeroDiskMultiDiskLastWinsAgreesWithConfig(t *testing.T) {
	cases := []struct {
		name     string
		src      string
		wantWarn bool // check should warn
		wantBudg int64
	}{
		{
			// last `disk` wins to 0 → zero budget → warn.
			name:     "last-wins-zero",
			src:      "example.com {\n  upstream web { to http://127.0.0.1:8080 }\n  cache { disk /var/cache/cadish 100GiB\n disk /var/cache/cadish 0 }\n  storage default -> disk\n}\n",
			wantWarn: true,
			wantBudg: 0,
		},
		{
			// last `disk` wins to a real budget → no warn.
			name:     "last-wins-nonzero",
			src:      "example.com {\n  upstream web { to http://127.0.0.1:8080 }\n  cache { disk /var/cache/cadish 0\n disk /var/cache/cadish 100GiB }\n  storage default -> disk\n}\n",
			wantWarn: false,
			wantBudg: 100 << 30,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// What config sees (the runtime source of truth).
			f, err := cadishfile.Parse("c.cadish", []byte(tc.src))
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			if len(f.Sites) != 1 {
				t.Fatalf("want 1 site, got %d", len(f.Sites))
			}
			budg, _ := config.DiskBudgetFromNodes(f.Sites[0].Body)
			if budg != tc.wantBudg {
				t.Errorf("config.DiskBudgetFromNodes = %d, want %d", budg, tc.wantBudg)
			}

			// What check does — must agree with config's budget notion.
			rep, err := CheckSource("c.cadish", []byte(tc.src))
			if err != nil {
				t.Fatalf("CheckSource: %v", err)
			}
			gotWarn := false
			for _, d := range rep.Diagnostics {
				if d.Code == "zero-disk-tier" {
					gotWarn = true
				}
			}
			if gotWarn != tc.wantWarn {
				t.Errorf("zero-disk-tier warn = %v, want %v (config budget %d); diagnostics: %+v", gotWarn, tc.wantWarn, budg, rep.Diagnostics)
			}
		})
	}
}

// TestNonZeroDiskTierNoWarn: a real disk budget with a `storage … -> disk` rule is
// the normal, intended configuration — no warning.
func TestNonZeroDiskTierNoWarn(t *testing.T) {
	src := "example.com {\n  upstream web { to http://127.0.0.1:8080 }\n  cache { disk /var/cache/cadish 100GiB }\n  storage default -> disk\n}\n"
	rep, err := CheckSource("c.cadish", []byte(src))
	if err != nil {
		t.Fatalf("CheckSource: %v", err)
	}
	for _, d := range rep.Diagnostics {
		if d.Code == "zero-disk-tier" {
			t.Errorf("unexpected zero-disk-tier warning for a non-zero disk tier: %+v", d)
		}
	}
}
