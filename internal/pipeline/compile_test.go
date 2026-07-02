package pipeline

import (
	"strings"
	"testing"

	"github.com/cadi-sh/cadish/internal/cadishfile"
)

func TestCompileErrors(t *testing.T) {
	tests := []struct {
		name    string
		src     string
		wantSub string // substring expected in the error message
	}{
		{"unknown-matcher-type", "x {\n @m bogus foo\n}\n", "unknown matcher type"},
		{"bad-path-regex", "x {\n @m path_regex (\n pass @m\n}\n", "invalid regex"},
		{"bad-ttl-duration", "x {\n cache_ttl default ttl 5y\n}\n", "duration"},
		{"bad-ttl-selector", "x {\n cache_ttl bogus ttl 5s\n}\n", "unknown selector"},
		{"status-no-codes", "x {\n cache_ttl status ttl 5s\n}\n", "at least one code"},
		{"ttl-missing-action", "x {\n cache_ttl default\n}\n", "ttl"},
		{"storage-bad-tier", "x {\n storage default -> ssd\n}\n", "ram or disk"},
		{"storage-missing-arrow", "x {\n storage default ram\n}\n", "->"},
		{"undefined-matcher", "x {\n pass @ghost\n}\n", "undefined matcher"},
		{"and-not-supported", "x {\n @a path /a/*\n @b path /b/*\n pass @a and @b\n}\n", "not supported in v1"},
		{"unresolved-import", "x {\n import other.cadish\n}\n", "SpliceImports"},
		{"unknown-directive", "x {\n frobnicate foo\n}\n", "unknown directive"},
		{"header-no-op", "x {\n cache_key path\n header\n}\n", "operation"},
		{"header-set-no-value", "x {\n cache_key path\n header X-Foo\n}\n", "needs a value"},
		{"route-unknown-upstream", "x {\n upstream web { to http://x }\n @s host_regex ^s\n route @s -> ghost\n}\n", "not a declared upstream"},
		{"respond-bad-code", "x {\n respond /h abc OK\n}\n", "status must be a number"},
		{"respond-status-too-high", "x {\n respond /x 70000\n}\n", "range 100–599"},
		{"respond-status-too-low", "x {\n respond /x 42\n}\n", "range 100–599"},
		{"respond-scoped-status-out-of-range", "x {\n @s host_regex ^s\n respond @s 700\n}\n", "range 100–599"},
		{"on-error-status-out-of-range", "x {\n upstream web { to http://x }\n respond on_error 999 down\n}\n", "range 100–599"},
		{"duplicate-matcher", "x {\n @m path /a/*\n @m path /b/*\n}\n", "duplicate matcher"},
		{"purge-no-when", "x {\n purge header X-T t\n}\n", "when"},
		{"redirect-extra-arg", "x {\n redirect ^/a$ 301 /b /c\n}\n", "extra"},
		{"redirect-scoped-extra-arg", "x {\n @s host_regex ^s\n redirect @s ^/a$ 301 /b /c\n}\n", "extra"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ce := compileErr(t, tt.src)
			if !strings.Contains(ce.Error(), tt.wantSub) {
				t.Errorf("error = %q, want substring %q", ce.Error(), tt.wantSub)
			}
			if ce.Pos.Line == 0 {
				t.Errorf("error %q should carry a source position", ce.Error())
			}
		})
	}
}

// TestRespondStatusInRangeCompiles guards the F7 fix: a valid in-range status still
// compiles for all three respond/on_error forms (the range check must not over-reject).
func TestRespondStatusInRangeCompiles(t *testing.T) {
	for _, src := range []string{
		"x {\n respond /x 503 nope\n}\n",                                      // exact-path form
		"x {\n @s host_regex ^s\n respond @s 429\n}\n",                        // scoped form
		"x {\n upstream web { to http://x }\n respond on_error 503 down\n}\n", // on_error
	} {
		if _, err := compileForTest(src); err != nil {
			t.Errorf("in-range respond status must compile, src %q: %v", src, err)
		}
	}
}

func compileForTest(src string) (*Pipeline, error) {
	f, err := cadishfile.Parse("test.cadish", []byte(src))
	if err != nil {
		return nil, err
	}
	return Compile(f.Sites[0])
}

func TestCompileErrorPosition(t *testing.T) {
	// The bad selector is on line 3; the error must point there.
	ce := compileErr(t, "x {\n cache_key path\n cache_ttl nope ttl 5s\n}\n")
	if ce.Pos.Line != 3 {
		t.Errorf("Pos.Line = %d, want 3 (%s)", ce.Pos.Line, ce.Error())
	}
}
