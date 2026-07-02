package pipeline

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/cadi-sh/cadish/internal/cadishfile"
)

// CAD-3: the `respond … { header … }` / `redirect … { header … }` block attaches
// literal operator header ops to the RECV short-circuit response (which answers
// before the deliver phase, so deliver-phase `header` directives never touch it).

func TestShortCircuitHeaderBlockEval(t *testing.T) {
	src := `example.com {
	upstream b { to http://x:80 }
	respond /maintenance 503 "Down" {
		header Retry-After 120
		header Cache-Control no-store
	}
	@lang cookie lang es
	redirect @lang 302 https://es.example.com{uri} no_store {
		header X-Redirect-By cadish
		header +Link "</a>; rel=one"
		header -X-Debug
	}
	cache_ttl default ttl 5m
}
`
	p := compileSrc(t, src)

	// respond: the synthetic decision carries the ops in directive order.
	dec := p.EvalRequest(&Request{Method: "GET", Host: "example.com", Path: "/maintenance", Query: url.Values{}})
	if dec.Synthetic == nil {
		t.Fatal("expected synthetic, got nil")
	}
	wantSyn := []HeaderOp{
		{Op: OpSet, Name: "Retry-After", Value: "120"},
		{Op: OpSet, Name: "Cache-Control", Value: "no-store"},
	}
	if len(dec.Synthetic.Headers) != len(wantSyn) {
		t.Fatalf("synthetic headers = %+v, want %+v", dec.Synthetic.Headers, wantSyn)
	}
	for i, w := range wantSyn {
		if dec.Synthetic.Headers[i] != w {
			t.Errorf("synthetic op[%d] = %+v, want %+v", i, dec.Synthetic.Headers[i], w)
		}
	}

	// redirect: the 3xx decision carries NoStore AND the ops.
	req := &Request{Method: "GET", Host: "example.com", Path: "/news", Query: url.Values{}, Header: http.Header{"Cookie": []string{"lang=es"}}}
	dec = p.EvalRequest(req)
	if dec.Redirect == nil {
		t.Fatal("expected redirect, got nil")
	}
	if !dec.Redirect.NoStore {
		t.Error("redirect must keep NoStore alongside the header block")
	}
	wantRdr := []HeaderOp{
		{Op: OpSet, Name: "X-Redirect-By", Value: "cadish"},
		{Op: OpAppend, Name: "Link", Value: "</a>; rel=one"},
		{Op: OpRemove, Name: "X-Debug"},
	}
	if len(dec.Redirect.Headers) != len(wantRdr) {
		t.Fatalf("redirect headers = %+v, want %+v", dec.Redirect.Headers, wantRdr)
	}
	for i, w := range wantRdr {
		if dec.Redirect.Headers[i] != w {
			t.Errorf("redirect op[%d] = %+v, want %+v", i, dec.Redirect.Headers[i], w)
		}
	}

	// A rule WITHOUT a block carries no ops (nil, so the edge IR omits the field).
	src2 := `example.com {
	upstream b { to http://x:80 }
	respond /health 200 "OK"
	redirect ^/a$ 301 https://example.com/b
	cache_ttl default ttl 5m
}
`
	p2 := compileSrc(t, src2)
	if d := p2.EvalRequest(&Request{Method: "GET", Host: "example.com", Path: "/health", Query: url.Values{}}); d.Synthetic == nil || d.Synthetic.Headers != nil {
		t.Errorf("block-less respond must carry nil Headers, got %+v", d.Synthetic)
	}
	if d := p2.EvalRequest(&Request{Method: "GET", Host: "example.com", Path: "/a", Query: url.Values{}}); d.Redirect == nil || d.Redirect.Headers != nil {
		t.Errorf("block-less redirect must carry nil Headers, got %+v", d.Redirect)
	}
}

// The scoped respond form takes the block too.
func TestShortCircuitHeaderBlockScopedRespond(t *testing.T) {
	src := `example.com {
	upstream b { to http://x:80 }
	@api path /api /api/*
	respond !@api 404 "not found" {
		header X-Robots-Tag noindex
	}
	cache_ttl default ttl 5m
}
`
	p := compileSrc(t, src)
	dec := p.EvalRequest(&Request{Method: "GET", Host: "example.com", Path: "/nope", Query: url.Values{}})
	if dec.Synthetic == nil {
		t.Fatal("expected synthetic, got nil")
	}
	if len(dec.Synthetic.Headers) != 1 || dec.Synthetic.Headers[0] != (HeaderOp{Op: OpSet, Name: "X-Robots-Tag", Value: "noindex"}) {
		t.Fatalf("scoped respond headers = %+v", dec.Synthetic.Headers)
	}
}

// Every restriction of the block surface is a LOUD compile error — never a silent
// drop (the recurring "silent degradation" pattern).
func TestShortCircuitHeaderBlockCompileErrors(t *testing.T) {
	cases := []struct {
		name    string
		body    string // site body
		wantErr string
	}{
		{
			"template value rejected",
			`respond /x 200 "ok" { header X-Who {http.user-agent} }`,
			"template placeholder",
		},
		{
			"Location rejected on redirect",
			`redirect ^/a$ 301 https://example.com/b { header Location https://evil.example/ }`,
			"Location",
		},
		{
			"Location rejected case-insensitively",
			`redirect ^/a$ 301 https://example.com/b { header location https://evil.example/ }`,
			"Location",
		},
		{
			"Content-Length rejected",
			`respond /x 200 "ok" { header Content-Length 9999 }`,
			"Content-Length",
		},
		{
			"delivery-phase special rejected",
			`respond /x 200 "ok" { header +cache_status X-Cache }`,
			"delivery-phase special",
		},
		{
			"non-header sub-directive rejected",
			`redirect ^/a$ 301 https://example.com/b { strip_cookies }`,
			"only `header` ops",
		},
		{
			"map-shaped block without the map keyword gets the map hint",
			`redirect 301 { /registro -> /register }`,
			"redirect CODE map",
		},
		{
			"per-op scope rejected",
			`respond /x 200 "ok" { header @m X-A 1 }`,
			"cannot carry its own @scope",
		},
		{
			"empty block rejected",
			`respond /x 200 "ok" { }`,
			"at least one `header` op",
		},
		{
			"on_error takes no block",
			`respond on_error 503 "down" { header Retry-After 30 }`,
			"respond on_error does not take",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			src := "example.com {\n\tupstream b { to http://x:80 }\n\t@m path /m\n\t" + tc.body + "\n\tcache_ttl default ttl 5m\n}\n"
			f, err := cadishfile.Parse("test.cadish", []byte(src))
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			_, err = Compile(f.Sites[0])
			if err == nil {
				t.Fatalf("expected compile error containing %q, got nil", tc.wantErr)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error = %q, want it to contain %q", err.Error(), tc.wantErr)
			}
		})
	}
}
