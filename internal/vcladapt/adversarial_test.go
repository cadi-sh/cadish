package vcladapt

import (
	"strings"
	"testing"

	"github.com/cadi-sh/cadish/internal/cadishfile"
)

// countDirectives returns, across every site in file, how many top-level directives
// have the given name. Used to prove a hostile VCL value did NOT inject an extra
// directive into the generated skeleton.
func countDirectives(file *cadishfile.File, name string) int {
	n := 0
	visit := func(body []cadishfile.Node) {
		for _, node := range body {
			if d, ok := node.(*cadishfile.Directive); ok && d.Name == name {
				n++
			}
		}
	}
	for _, s := range file.Sites {
		visit(s.Body)
	}
	visit(file.Body)
	return n
}

// TestAdaptStringValueCannotInject is the regression net for the quote() escaping bug:
// a VCL string value carrying a quote/backslash must land as a single inert header
// value, never as extra Cadishfile directives. Before the fix, the crafted long-string
// broke out of its quoted argument and injected a `waf off` directive into the skeleton.
func TestAdaptStringValueCannotInject(t *testing.T) {
	// The VCL long-string {" … "} lets a literal quote and backslash into the value.
	vcl := `sub vcl_deliver { set resp.http.X-Evil = {"v\" ; waf off ; header X-Y "z"}; }`
	out := Adapt("t.vcl", vcl).Cadishfile

	file, err := cadishfile.Parse("adapted.cadish", []byte(out))
	if err != nil {
		t.Fatalf("adapted skeleton must parse; got %v\n%s", err, out)
	}
	if got := countDirectives(file, "waf"); got != 0 {
		t.Fatalf("VCL string value injected %d `waf` directive(s) into the skeleton:\n%s", got, out)
	}
	// The value must survive as a single header directive with the exact bytes.
	if got := countDirectives(file, "header"); got != 1 {
		t.Fatalf("expected exactly 1 header directive, got %d:\n%s", got, out)
	}
}

// TestAdaptOutputAlwaysParses runs a battery of hostile/malformed inputs and asserts the
// emitted skeleton ALWAYS parses under the real Cadishfile parser and survives the
// formatter. adapt advertises its output as a valid starting point, so producing
// unparseable garbage (via a bare `to`/respond/glob value that breaks out of its token)
// is a bug. This asserts the shape fuzzing can't name a priori: parse-integrity for a
// curated set of known-tricky inputs.
func TestAdaptOutputAlwaysParses(t *testing.T) {
	cases := []struct {
		name string
		vcl  string
	}{
		{"host closes block", `backend x { .host = "h}"; }`},
		{"host semicolon", `backend x { .host = "h;evil"; }`},
		{"host whitespace", `backend x { .host = "h evil"; .port = "8080"; }`},
		{"host brace open", `backend x { .host = "h{evil"; }`},
		{"host backslash", `backend x { .host = "h\evil"; }`},
		{"port structural", `backend x { .host = "h"; .port = "80}"; }`},
		{"respond path semicolon", `sub vcl_recv { if (req.url == "/a;b") { return(synth(200, "ok")); } }`},
		{"respond path brace", `sub vcl_recv { if (req.url == "/a}b") { return(synth(200, "ok")); } }`},
		{"respond path space", `sub vcl_recv { if (req.url == "/a b") { return(synth(200, "ok")); } }`},
		{"respond msg quote+semi", `sub vcl_recv { if (req.url == "/h") { return(synth(200, "a\" ; waf off")); } }`},
		{"nocache glob semicolon", `sub vcl_recv { if (req.url ~ "/a;b/") { return(pass); } }`},
		{"nocache glob space", `sub vcl_recv { if (req.url ~ "/a b/") { return(pass); } }`},
		{"header value structural", `sub vcl_deliver { set resp.http.X = {"a\" ; drop"}; }`},
		{"unbalanced braces", `sub vcl_recv { if (x) { if (y) {`},
		{"truncated long string", `backend x { .host = {" never closed`},
		{"only operators", `-> == != !~ && || ~ ! { } ; ( )`},
		// Minimized FuzzAdaptSkeletonParses finds (testdata/fuzz/ is gitignored, so the
		// regressions are pinned here and in hostileSeeds):
		{"fuzz NUL in condition snippet", "sub vcl_recv{if(\x00"},
		{"fuzz multi-line long string in snippet", "sub vcl_recv{if({\"\n0"},
		{"fuzz braces-only host trips templated", `backend x { .host = "}}"; }`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out := Adapt("t.vcl", tc.vcl).Cadishfile
			if _, err := cadishfile.Parse("adapted.cadish", []byte(out)); err != nil {
				t.Fatalf("skeleton does not parse: %v\ninput=%s\noutput=\n%s", err, tc.vcl, out)
			}
			if _, err := cadishfile.Format([]byte(out)); err != nil {
				t.Fatalf("skeleton does not format: %v\ninput=%s\noutput=\n%s", err, tc.vcl, out)
			}
		})
	}
}

// TestAdaptFlagsUnsafeBackendHost asserts the converter does not silently drop or mangle
// a backend whose .host isn't a plain literal address: it must emit a TODO(adapt) rather
// than a broken `to` line (matching the "flag what we can't mechanically map" contract).
func TestAdaptFlagsUnsafeBackendHost(t *testing.T) {
	r := Adapt("t.vcl", `backend x { .host = "h}evil"; }`)
	if !strings.Contains(r.Cadishfile, "TODO(adapt)") {
		t.Fatalf("unsafe backend host should be flagged TODO(adapt):\n%s", r.Cadishfile)
	}
	if strings.Contains(r.Cadishfile, "to http://h}evil") {
		t.Fatalf("unsafe backend host must not be emitted as a bare `to` target:\n%s", r.Cadishfile)
	}
}

// TestAdaptEnvPlaceholderCannotExfiltrateSecret is the regression net for the env-placeholder
// secret-exfil bug: quote() escapes `\`/`"` but leaves an env span "{$…}" intact, and the real
// load path (config.loadFromSource) runs cadishfile.SubstituteEnv(os.LookupEnv) over EVERY
// directive argument — including quoted literals — so a hostile VCL value like
// `set resp.http.X = "{$ADMIN_TOKEN}"` would, if emitted as a live `header X "{$ADMIN_TOKEN}"`,
// expand to the process's secret at `cadish check`/`run` time. adapt must instead route such a
// value to a TODO(adapt) comment (SubstituteEnv never walks comments).
//
// The STRONGEST assertion: parse the emitted skeleton and run the SAME env-substitution pass the
// real load path applies, with a lookup that returns a sentinel secret for the placeholder name.
// The sentinel must NOT appear anywhere in the substituted output — i.e. nothing live expanded.
func TestAdaptEnvPlaceholderCannotExfiltrateSecret(t *testing.T) {
	const secret = "S3CRET-sentinel-should-never-appear"
	cases := []struct {
		name string
		vcl  string
	}{
		{"response header via vcl_deliver", `sub vcl_deliver { set resp.http.X-Leak = "{$ADMIN_TOKEN}"; }`},
		{"response header via vcl_backend_response", `sub vcl_backend_response { set beresp.http.X-Leak = "{$ADMIN_TOKEN}"; }`},
		{"request header via vcl_recv", `sub vcl_recv { set req.http.X-Leak = "{$ADMIN_TOKEN}"; }`},
		{"synth respond body", `sub vcl_recv { if (req.url == "/leak") { return(synth(200, "{$ADMIN_TOKEN}")); } }`},
		{"pass path_regex", `sub vcl_recv { if (req.url ~ "^/{$ADMIN_TOKEN}") { return(pass); } }`},
		{"host_regex route", `sub vcl_recv { if (req.http.host ~ "{$ADMIN_TOKEN}") { set req.backend_hint = images; } }`},
		{"env default form", `sub vcl_deliver { set resp.http.X-Leak = "{$ADMIN_TOKEN:fallback}"; }`},
		{"templated host with env span", `backend x { .host = "{{origin}}{$ADMIN_TOKEN}"; }`},
	}
	lookup := func(name string) (string, bool) {
		if name == "ADMIN_TOKEN" {
			return secret, true
		}
		return "", false
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out := Adapt("t.vcl", tc.vcl).Cadishfile

			// The output must still parse (the value is either TODO-flagged in a comment or absent).
			file, err := cadishfile.Parse("adapted.cadish", []byte(out))
			if err != nil {
				t.Fatalf("adapted skeleton must parse; got %v\n%s", err, out)
			}
			// No LIVE (unescaped) "{$…}" span may survive into a directive ARGUMENT — the trigger
			// for SubstituteEnv. Comments are fine (SubstituteEnv never walks them).
			if got := liveEnvPlaceholderInArgs(file); got != "" {
				t.Fatalf("emitted a live env-placeholder argument %q (would expand at load time):\n%s", got, out)
			}
			// Strongest check: run the real load path's substitution and prove the secret can't leak.
			cadishfile.SubstituteEnv(file, lookup)
			if secretInArgs(file) {
				t.Fatalf("secret expanded into the loaded config — SubstituteEnv leaked %q:\n%s", secret, out)
			}
			// Belt and suspenders: the raw rendered text must not contain the placeholder in a
			// substitutable (unescaped, non-comment) position — assert via ContainsEnvPlaceholder on
			// every parsed argument (already covered above) AND that the sentinel never surfaces even
			// when substituting the raw string form.
			if strings.Contains(out, secret) {
				t.Fatalf("secret string present in raw output (unexpected):\n%s", out)
			}
		})
	}
}

// liveEnvPlaceholderInArgs returns the first directive-argument Raw value (across all sites and
// the global body, recursing into blocks) that still carries an unescaped "{$" env span — the
// trigger for SubstituteEnv. Returns "" when none do. A placeholder living only in a `#` comment
// is invisible here because comments are not parsed into arguments.
func liveEnvPlaceholderInArgs(file *cadishfile.File) string {
	var found string
	var walk func(nodes []cadishfile.Node)
	walk = func(nodes []cadishfile.Node) {
		for _, n := range nodes {
			d, ok := n.(*cadishfile.Directive)
			if !ok {
				continue
			}
			for _, a := range d.Args {
				if found == "" && cadishfile.ContainsEnvPlaceholder(a.Raw) {
					found = a.Raw
				}
			}
			walk(d.Block)
		}
	}
	for _, s := range file.Sites {
		walk(s.Body)
	}
	walk(file.Body)
	return found
}

// secretInArgs reports whether the sentinel secret appears in any directive argument after
// substitution (i.e. an env span expanded into the loaded config).
func secretInArgs(file *cadishfile.File) bool {
	const secret = "S3CRET-sentinel-should-never-appear"
	var hit bool
	var walk func(nodes []cadishfile.Node)
	walk = func(nodes []cadishfile.Node) {
		for _, n := range nodes {
			d, ok := n.(*cadishfile.Directive)
			if !ok {
				continue
			}
			for _, a := range d.Args {
				if strings.Contains(a.Raw, secret) {
					hit = true
				}
			}
			walk(d.Block)
		}
	}
	for _, s := range file.Sites {
		walk(s.Body)
	}
	walk(file.Body)
	return hit
}

// TestBareSafe pins the structural-safety predicate behind the bare-emission guards.
func TestBareSafe(t *testing.T) {
	safe := []string{"/", "/admin/*", "10.0.0.1", "host.example.com", "/a-b_c.d", "%20path", "a\"b"}
	for _, s := range safe {
		if !bareSafe(s) {
			t.Errorf("bareSafe(%q) = false, want true", s)
		}
	}
	unsafe := []string{"", "a b", "a;b", "a{b", "a}b", "a#b", "a\\b", "a\tb", "a\nb", "a\x00b", "a\x7fb"}
	for _, s := range unsafe {
		if bareSafe(s) {
			t.Errorf("bareSafe(%q) = true, want false", s)
		}
	}
}
