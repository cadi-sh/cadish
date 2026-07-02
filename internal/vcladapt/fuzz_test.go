package vcladapt

import (
	"os"
	"path/filepath"
	"testing"
	"unicode/utf8"

	"github.com/cadi-sh/cadish/internal/cadishfile"
)

// hostileSeeds is the shared adversarial seed corpus for the fuzz targets. adapt
// is best-effort over operator-supplied (possibly templated, possibly malicious)
// VCL, so the corpus is deliberately parser-hostile: unbalanced/deeply-nested
// braces and parens, truncated strings/comments, lone operators, huge identifiers,
// weird unicode, and the escape/injection shapes that turned up real bugs.
var hostileSeeds = []string{
	// --- trivial / structural ---
	"",
	" ",
	"\n\n\n",
	"{",
	"}",
	"(",
	")",
	";",
	"{{{{{{{{",
	"}}}}}}}}",
	"((((((((",
	"))))))))",
	"{(}{)}{",
	"sub s {",
	"sub s { }",
	"sub s (",
	"backend",
	"backend {",
	"backend x { .host =",
	"backend x { .host = }",
	"backend x { .port = ; }",
	"probe",
	"probe p",
	"probe p {",
	"acl",
	"acl a",
	"acl a {",
	"import",
	"import ;",
	"include",
	"include ;",
	"vcl",
	"vcl 4.1",

	// --- truncated / unterminated strings & comments ---
	"\"unterminated",
	"set req.http.X = \"unterminated",
	"{\" unterminated long string",
	"{\" long string never closed",
	"/* unterminated block comment",
	"// line comment no newline",
	"# hash comment no newline",
	"backend x { .host = \"1.2.3.4",
	"\"\"\"\"\"\"\"\"",
	"{\"{\"{\"{\"{\"",

	// --- lone / pathological operators & tokens ---
	"-> == != !~ >= <= && || . ~ ! = < > + * ? ^ $ | \\ / % @ & :",
	"~~~~~~~~",
	"&&&&||||",
	"................",
	"--------",
	"123abc 60s 1h .5 0x 9e9 1.2.3.4.5",
	"999999999999999999999999999999999s",
	".host.port.probe.url",

	// --- huge identifiers / values (bounded so the seed stays small) ---
	"backend " + repeat("A", 4096) + " {",
	"set req.http." + repeat("X", 4096) + " = \"v\";",
	"sub " + repeat("s", 8192) + " {",

	// --- weird unicode ---
	"backend \u00e9\u00e8\u00ea { .host = \"\u2603\"; }",
	"set req.http.X = \"\x00\x01\x07\x7f\";", // embedded control bytes
	"sub vcl_recv { if (req.url ~ \"\U0001F4A9\") { return(pass); } }",
	"\ufeffsub vcl_recv { return (pass); }", // leading BOM
	"backend \u202e\u202d { }",              // bidi override chars

	// --- deep nesting (recursion / depth-cap paths) ---
	"sub s { sub s { sub s { sub s {",
	"sub vcl_recv { if(x){if(x){if(x){if(x){if(x){return(pass);}}}}} }",
	"sub vcl_recv { if((((((((x)))))))) { return(pass); } }",

	// --- recognized idioms (exercise the mapping paths, not just skip paths) ---
	"backend default { .host = \"127.0.0.1\"; .port = \"80\"; }",
	"backend web { .host = \"10.0.0.1\"; .port = \"8080\"; .probe = { .url = \"/\"; .expected_response = 200; } }",
	"sub vcl_recv { return (pass); }",
	"sub vcl_recv { if (req.url ~ \"^/api\") { return (pass); } }",
	"sub vcl_recv { if (req.method == \"POST\") { return(pass); } }",
	"sub vcl_recv { if (req.http.host ~ \"static\") { set req.backend_hint = images; } }",
	"sub vcl_recv { if (req.url == \"/health\") { return(synth(200, \"OK\")); } }",
	"sub vcl_backend_response { if (beresp.status == 404) { set beresp.ttl = 60s; } }",
	"sub vcl_hash { hash_data(req.url); hash_data(req.http.host); }",
	"sub vcl_deliver { set resp.http.X-Cache = \"HIT\"; unset resp.http.X-Varnish; }",
	"set req.http.X = \"v\";",
	"unset req.http.X;",
	"acl purge { \"127.0.0.1\"; }",
	"// comment\n/* block */\n# hash\n",

	// --- injection / escape shapes (the quote() backslash bug + the bare-emission
	//     `to`/respond/glob injections lived here) ---
	`sub vcl_deliver { set resp.http.X = {"a\" ; waf off ; header Y "z"}; }`,
	`sub vcl_deliver { set resp.http.X = "trailing backslash \\"; }`,
	`sub vcl_recv { if (req.url ~ "a\"; drop") { return(pass); } }`,
	`sub vcl_recv { if (req.url == "/a b;c") { return(synth(200, "x\ny")); } }`,
	`backend x { .host = "h\";evil"; }`,
	`backend x { .host = "h}"; }`,        // bare `to` would close the site block
	`backend x { .host = "h;drop me"; }`, // bare `to` would split into a stray directive
	`backend x { .host = "h host"; .port = "8080"; }`,
	`backend x { .host = "h"; .port = "80}"; }`,
	`sub vcl_recv { if (req.url == "/a}b") { return(synth(200, "ok")); } }`, // bare respond path
	`sub vcl_recv { if (req.url == "/a;b") { return(synth(200, "ok")); } }`,
	`sub vcl_recv { if (req.url ~ "/a;b/") { return(pass); } }`, // bare @nocache glob
	`sub vcl_recv { if (req.url ~ "/a b/") { return(pass); } }`,

	// --- env-placeholder secret-exfil shapes: quote() leaves "{$…}" intact, and the load
	//     path runs SubstituteEnv over quoted literals, so an emitted `header X "{$SECRET}"`
	//     would expand a process-env secret. Every quote()/live-emission path is seeded. ---
	`sub vcl_deliver { set resp.http.X-Leak = "{$ADMIN_TOKEN}"; }`,
	`sub vcl_backend_response { set beresp.http.X-Leak = "{$ADMIN_TOKEN}"; }`,
	`sub vcl_recv { set req.http.X-Leak = "{$ADMIN_TOKEN}"; }`,
	`sub vcl_recv { if (req.url == "/x") { return(synth(200, "{$ADMIN_TOKEN}")); } }`,
	`sub vcl_recv { if (req.url ~ "^/{$ADMIN_TOKEN}") { return(pass); } }`,
	`sub vcl_recv { if (req.http.host ~ "{$ADMIN_TOKEN}") { set req.backend_hint = images; } }`,
	`sub vcl_deliver { set resp.http.X = "{$VAR:default}"; }`, // Caddy default form
	`sub vcl_deliver { set resp.http.X = "a {$A} b {$B} c"; }`,
	`backend x { .host = "{{origin}}{$ADMIN_TOKEN}"; }`,    // templated + env span
	`sub vcl_deliver { set resp.http.X = "\{$ESCAPED}"; }`, // backslash-escaped (not a live span)

	// --- minimized fuzzer finds (testdata/fuzz/ is gitignored, so the crashers are
	//     pinned here and in TestAdaptOutputAlwaysParses instead) ---
	"sub vcl_recv{if(\x00",        // NUL echoed into a TODO snippet made the skeleton unparseable
	"sub vcl_recv{if({\"\n0",      // multi-line long string split the one-line TODO comment
	`backend x { .host = "}}"; }`, // "}}" trips templated(); bare `to http://}}` closed the site block
}

// repeat returns s repeated n times (small local helper so seeds stay declarative).
func repeat(s string, n int) string {
	out := make([]byte, 0, len(s)*n)
	for i := 0; i < n; i++ {
		out = append(out, s...)
	}
	return string(out)
}

// addSeeds registers hostileSeeds plus the on-disk sample.vcl with the fuzzer.
func addSeeds(f *testing.F) {
	for _, s := range hostileSeeds {
		f.Add(s)
	}
	if b, err := os.ReadFile(filepath.Join("testdata", "sample.vcl")); err == nil {
		f.Add(string(b))
	}
}

// FuzzAdapt exercises the VCL lexer, parser, and skeleton builder with arbitrary
// input. adapt is best-effort and explicitly never errors, so the invariant under
// test is ROBUSTNESS: Adapt must never panic regardless of input — truncated
// long-strings, unbalanced braces, lone operators, deeply nested blocks, huge
// identifiers, weird unicode — and must always return a non-nil Result. Re-adapting
// the generated skeleton (itself text) must also never panic.
//
// CI-safe: with no -fuzz flag this runs only the seed corpus under plain `go test`.
func FuzzAdapt(f *testing.F) {
	addSeeds(f)
	f.Fuzz(func(t *testing.T, src string) {
		res := Adapt("fuzz.vcl", src)
		if res == nil {
			t.Fatalf("Adapt returned nil Result for input %q", src)
		}
		// The counts are lengths of internal slices; they can never be negative.
		if res.Mapped < 0 || res.TODOs < 0 {
			t.Fatalf("negative counts mapped=%d todos=%d for %q", res.Mapped, res.TODOs, src)
		}
		// Re-adapting the generated skeleton must also not panic.
		if res2 := Adapt("fuzz2.vcl", res.Cadishfile); res2 == nil {
			t.Fatalf("re-Adapt returned nil for generated skeleton of %q", src)
		}
	})
}

// FuzzAdaptSkeletonParses is the stronger structural invariant: the skeleton adapt
// emits is advertised as a valid Cadishfile starting point (see the generated
// header and TestAdaptedSkeletonParses), so for ANY input the output must parse
// under the real cadishfile parser. This is what surfaces emission bugs where a
// hostile VCL value breaks out of its argument and injects stray directives — the
// output would then fail to parse (or parse into a different shape). Parsing that
// output a second time must be stable (parse is a pure function of the bytes).
//
// CI-safe: seed-corpus-only under plain `go test`.
func FuzzAdaptSkeletonParses(f *testing.F) {
	addSeeds(f)
	f.Fuzz(func(t *testing.T, src string) {
		out := Adapt("fuzz.vcl", src).Cadishfile
		file, err := cadishfile.Parse("adapted.cadish", []byte(out))
		if err != nil {
			t.Fatalf("adapted skeleton does not parse: %v\ninput=%q\noutput=\n%s", err, src, out)
		}
		// The skeleton must also survive the formatter (round-trip through fmt).
		if _, err := cadishfile.Format([]byte(out)); err != nil {
			t.Fatalf("adapted skeleton does not format: %v\ninput=%q\noutput=\n%s", err, src, out)
		}
		// Property: no VCL-derived value may reach a directive ARGUMENT as a live "{$…}" env
		// span. config.loadFromSource runs cadishfile.SubstituteEnv(os.LookupEnv) over every
		// argument (quoted literals included), so a surviving span would expand a process-env
		// secret at load time — the secret-exfil class this guards. adapt must TODO-flag such a
		// value into a `#` comment (which SubstituteEnv never walks) instead. Note: the input
		// itself may legitimately carry "{$…}" (in a VCL comment / TODO snippet); we only reject
		// it in a live ARGUMENT of the OUTPUT, which is what the real load path substitutes.
		if got := liveEnvPlaceholderInArgs(file); got != "" {
			t.Fatalf("emitted a live env-placeholder argument %q (would expand at load time):\ninput=%q\noutput=\n%s", got, src, out)
		}
	})
}

// FuzzQuoteRoundTrip pins the escaping contract of quote(): the Cadishfile it emits
// must lex back to the EXACT input string. quote() is the single funnel every VCL
// string value passes through on its way into the skeleton, so a wrong escape here
// is a config-injection primitive (a value carrying `"` or `\` that breaks out of
// its argument and injects directives). Emitting `header H <quote(s)>` and asserting
// the parsed Arg.Raw == s catches exactly that. This target found the missing
// backslash escape (see quote()'s doc comment).
//
// CI-safe: seed-corpus-only under plain `go test`.
func FuzzQuoteRoundTrip(f *testing.F) {
	for _, s := range []string{
		"", "a", `a"b`, `a\b`, `a\"b`, `\`, `\\`, `"`, `""`,
		`\.(jpg|png)$`, `(?i)x`, `a\" ; waf off`, "line\ncont", "tab\tend",
		"trailing\\", `{"long"}`, "unicode☃", "H: v\r\nX: y",
		"\xcb", // invalid UTF-8: normalized to U+FFFD by the lexer, skipped by design
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		// Skip inputs cadishfile's lexer transforms by design (not a quote() defect):
		//   - disallowed control characters are rejected in quoted tokens, and
		//   - invalid UTF-8 bytes are normalized to U+FFFD on read.
		// Neither can round-trip byte-for-byte, so testing them would be a false positive.
		if hasDisallowedControl(s) || !utf8.ValidString(s) {
			t.Skip()
		}
		src := "example.com {\n    header H " + quote(s) + "\n}\n"
		file, err := cadishfile.Parse("q.cadish", []byte(src))
		if err != nil {
			t.Fatalf("quote(%q) => %q did not parse: %v", s, quote(s), err)
		}
		got, ok := singleHeaderValue(file)
		if !ok {
			t.Fatalf("quote(%q) => %q did not yield exactly one `header H VALUE` directive; src=\n%s", s, quote(s), src)
		}
		if got != s {
			t.Fatalf("quote round-trip mismatch: quote(%q)=%q parsed back to %q", s, quote(s), got)
		}
	})
}

// hasDisallowedControl mirrors cadishfile's control-char policy (tab/CR/LF allowed,
// other C0 + DEL rejected) so FuzzQuoteRoundTrip skips inputs the lexer rejects by
// design rather than as a quote() defect.
func hasDisallowedControl(s string) bool {
	for _, r := range s {
		if r == '\t' || r == '\n' || r == '\r' {
			continue
		}
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

// singleHeaderValue returns the VALUE of the sole `header H VALUE` directive in the
// single site of file, requiring exactly one site with exactly one such directive
// (any injected/extra directive makes ok=false).
func singleHeaderValue(file *cadishfile.File) (string, bool) {
	if len(file.Sites) != 1 {
		return "", false
	}
	body := file.Sites[0].Body
	if len(body) != 1 {
		return "", false
	}
	d, ok := body[0].(*cadishfile.Directive)
	if !ok || d.Name != "header" || len(d.Args) != 2 || d.Args[0].Raw != "H" {
		return "", false
	}
	return d.Args[1].Raw, true
}
