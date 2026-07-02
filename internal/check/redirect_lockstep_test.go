package check

import (
	"os"
	"strings"
	"testing"

	"github.com/cadi-sh/cadish/internal/cadishfile"
	"github.com/cadi-sh/cadish/internal/pipeline"
)

func readSource(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile(name)
	if err != nil {
		t.Fatalf("read %s: %v", name, err)
	}
	return string(data)
}

// The cost catalog (directiveUsages) and the runtime parser (pipeline.compileRedirect)
// each classify a `redirect` directive's FORM — scope-only vs combined scope+regex vs
// bare regex vs map. They used to re-derive the "is this leading token a redirect CODE
// or a PATH_REGEX?" decision independently; the token predicate is now shared
// (pipeline.IsRedirectCodeToken, consumed by catalog), but the surrounding form
// disambiguation still lives in both packages.
//
// TestRedirectClassificationLockstep pins the two together so drift breaks the build
// instead of silently diverging (CAD-58): for each representative directive it asserts
//
//   - pipeline.Compile ACCEPTS it (so the catalog is classifying a form the parser
//     actually recognises — if the grammar drops/renames a form, this fails), and
//   - directiveUsages classifies its cost EXACTLY as the parser's form implies (leading
//     @scope refs -> u.refs; a path regex -> one path_regex inline; a leading CODE ->
//     no regex cost).
//
// The boundary cases (an all-digit PATH_REGEX; a scope-only `CODE TARGET no_store` that
// also leaves three trailing args) are the ones the shared predicate exists to get
// right; keeping them here means a change to either side's disambiguation is caught.
func TestRedirectClassificationLockstep(t *testing.T) {
	cases := []struct {
		name    string
		line    string // the redirect directive, verbatim
		refs    int    // expected leading @matcher scope refs
		regexes int    // expected path_regex inline cost tokens
	}{
		{"bare-regex", `redirect (?i)^/es(/.*)?$ 301 https://{host}/en$1`, 0, 1},
		{"map-form", "redirect 301 map {\n\t\t/registro -> /register\n\t}", 0, 1},
		{"scope-only", `redirect @s 308 https://{host}/x`, 1, 0},
		{"scope-only-no-store", `redirect @s 301 https://{host}/x no_store`, 1, 0},
		{"combined-scope-regex", `redirect @s ^/a(/.*)?$ 308 https://{host}/x$1`, 1, 1},
		{"combined-all-digit-regex", `redirect @s 12 301 https://{host}/x`, 1, 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			src := "site.example {\n" +
				"\t@s path /a*\n" +
				"\tupstream b { to http://x:80 }\n" +
				"\t" + tc.line + "\n" +
				"}\n"

			// 1) The parser must accept the form (proves catalog isn't classifying a
			//    grammar the runtime rejects).
			file, err := cadishfile.Parse("lockstep.cadish", []byte(src))
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			if len(file.Sites) != 1 {
				t.Fatalf("want 1 site, got %d", len(file.Sites))
			}
			if _, err := pipeline.Compile(file.Sites[0]); err != nil {
				t.Fatalf("pipeline.Compile rejected a form the catalog classifies: %v", err)
			}

			// 2) The catalog's cost classification must match the parser's form.
			d := findDirective(t, file.Sites[0].Body, "redirect")
			u := directiveUsages(d)
			if got := len(u.refs); got != tc.refs {
				t.Errorf("directiveUsages refs = %d, want %d (catalog↔parser scope drift)", got, tc.refs)
			}
			regexes := 0
			for _, in := range u.inlines {
				if in.typ == "path_regex" {
					regexes++
				}
			}
			if regexes != tc.regexes {
				t.Errorf("directiveUsages path_regex inlines = %d, want %d (catalog↔parser form drift)", regexes, tc.regexes)
			}
		})
	}
}

func findDirective(t *testing.T, body []cadishfile.Node, name string) *cadishfile.Directive {
	t.Helper()
	for _, n := range body {
		if d, ok := n.(*cadishfile.Directive); ok && d.Name == name {
			return d
		}
	}
	t.Fatalf("directive %q not found in site body", name)
	return nil
}

// TestRedirectCodeTokenSourceConsumed is a belt-and-suspenders guard that the catalog
// really CONSUMES the parser's redirect-code predicate rather than re-deriving one: the
// catalog source must reference pipeline.IsRedirectCodeToken and must NOT declare its own
// isRedirectCodeToken. If someone reintroduces a local copy, this fails.
func TestRedirectCodeTokenSourceConsumed(t *testing.T) {
	// Behavioural lockstep across the full 3xx boundary and neighbours.
	for _, raw := range []string{"300", "301", "302", "303", "304", "307", "308", "309", "12", "abc", ""} {
		// The catalog path (directiveUsages) and the parser agree because they call the
		// same function; assert the exported predicate matches the documented 3xx set so a
		// change to the parser's set is a conscious, test-visible edit.
		want := raw == "301" || raw == "302" || raw == "303" || raw == "307" || raw == "308"
		if got := pipeline.IsRedirectCodeToken(raw); got != want {
			t.Errorf("pipeline.IsRedirectCodeToken(%q) = %v, want %v", raw, got, want)
		}
	}
	if strings.Contains(readSource(t, "catalog.go"), "func isRedirectCodeToken(") {
		t.Error("catalog.go re-declares isRedirectCodeToken — consume pipeline.IsRedirectCodeToken instead")
	}
	if !strings.Contains(readSource(t, "catalog.go"), "pipeline.IsRedirectCodeToken") {
		t.Error("catalog.go no longer consumes pipeline.IsRedirectCodeToken — the drift guard is moot")
	}
}
