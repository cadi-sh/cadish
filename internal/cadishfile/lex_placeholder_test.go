package cadishfile

import (
	"strings"
	"testing"
	"time"
)

// TestPlaceholderEdgeFormsTokenize pins the exact tokenization of the
// placeholder edge-forms. The env-placeholder look-ahead was reworked to be
// linear (see computePlaceholderMatches); this table guards against any change
// to the observable tokenization the linear rewrite must preserve. A '{'
// immediately balanced by a '}' within a whitespace-free run is a single
// placeholder word ("{$VAR}", "{device}", ...); an unbalanced or
// whitespace-broken '{' is a block-opening brace.
func TestPlaceholderEdgeFormsTokenize(t *testing.T) {
	type want struct {
		kind TokenKind
		text string
	}
	cases := []struct {
		name string
		src  string
		want []want
	}{
		{
			name: "env placeholder",
			src:  "x {$VAR}",
			want: []want{{TokenWord, "x"}, {TokenWord, "{$VAR}"}, {TokenEOF, ""}},
		},
		{
			name: "env placeholder with default",
			src:  "x {$VAR:default}",
			want: []want{{TokenWord, "x"}, {TokenWord, "{$VAR:default}"}, {TokenEOF, ""}},
		},
		{
			name: "generic placeholders no dollar",
			src:  "x {http.X-Foo} {device}",
			want: []want{{TokenWord, "x"}, {TokenWord, "{http.X-Foo}"}, {TokenWord, "{device}"}, {TokenEOF, ""}},
		},
		{
			name: "partial dollar open is brace then word",
			src:  "{$",
			want: []want{{TokenOpenBrace, "{"}, {TokenWord, "$"}, {TokenEOF, ""}},
		},
		{
			name: "double open then placeholder",
			src:  "{{$X}",
			want: []want{{TokenOpenBrace, "{"}, {TokenWord, "{$X}"}, {TokenEOF, ""}},
		},
		{
			name: "bare brace terminating a value word",
			src:  "foo{",
			want: []want{{TokenWord, "foo"}, {TokenOpenBrace, "{"}, {TokenEOF, ""}},
		},
		{
			name: "empty and nested braces are placeholder words",
			src:  "a {} {{}}",
			want: []want{{TokenWord, "a"}, {TokenWord, "{}"}, {TokenWord, "{{}}"}, {TokenEOF, ""}},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			toks := lexAll(t, tc.src)
			if len(toks) != len(tc.want) {
				t.Fatalf("token count = %d, want %d: %v", len(toks), len(tc.want), toks)
			}
			for i, w := range tc.want {
				if toks[i].Kind != w.kind || toks[i].Text != w.text {
					t.Errorf("token %d = %s(%q), want %s(%q)", i, toks[i].Kind, toks[i].Text, w.kind, w.text)
				}
			}
		})
	}
}

// TestPlaceholderRoundTripStable confirms parse->format->parse does not change
// the tokenization of placeholder edge-forms after the linear rewrite.
func TestPlaceholderRoundTripStable(t *testing.T) {
	for _, src := range []string{
		"x {$VAR}\n",
		"x {$VAR:default}\n",
		"x {http.X-Foo} {device}\n",
	} {
		out1, err := Format([]byte(src))
		if err != nil {
			t.Fatalf("Format(%q) error: %v", src, err)
		}
		out2, err := Format(out1)
		if err != nil {
			t.Fatalf("re-Format(%q) error: %v", out1, err)
		}
		if string(out1) != string(out2) {
			t.Errorf("format not stable for %q: %q vs %q", src, out1, out2)
		}
	}
}

// TestPlaceholderLexingIsLinear is the O(n^2) DoS regression guard. A
// whitespace-free run of '{' has no closing brace, so every '{' is a block
// opener; the previous look-ahead re-scanned to EOF once per brace, making
// tokenization O(n^2) (measured minutes of CPU for ~1 MB of '{'). With the
// precomputed placeholder-match table it is linear. We assert both the exact
// token count and a generous wall-clock bound: the linear lexer finishes in a
// few milliseconds, while the old O(n^2) behavior needed tens of seconds at
// this size.
func TestPlaceholderLexingIsLinear(t *testing.T) {
	const n = 200_000
	src := []byte(strings.Repeat("{", n))

	start := time.Now()
	toks, err := tokenize("dos", src)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("tokenize error: %v", err)
	}
	// n block-opening braces plus a trailing EOF.
	if len(toks) != n+1 {
		t.Fatalf("token count = %d, want %d", len(toks), n+1)
	}
	for i := 0; i < n; i++ {
		if toks[i].Kind != TokenOpenBrace {
			t.Fatalf("token %d = %s, want '{'", i, toks[i].Kind)
		}
	}
	if elapsed > 3*time.Second {
		t.Fatalf("tokenizing %d braces took %v (want linear, well under a second); O(n^2) lexing may have regressed", n, elapsed)
	}
}
