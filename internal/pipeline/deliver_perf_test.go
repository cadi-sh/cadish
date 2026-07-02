package pipeline

import (
	"net/http"
	"testing"
)

// TestEvalDeliverUpstreamMatchesResolve checks the F2 optimization is behavior-
// preserving: EvalDeliverUpstream with the upstream EvalRequest resolved yields the
// exact same decision as EvalDeliver (which resolves it itself), including for a
// response-header rule whose scope depends on the routed `upstream`.
func TestEvalDeliverUpstreamMatchesResolve(t *testing.T) {
	p, err := compileEncodeSite(t, `example.com {
		upstream a { to http://a:80 }
		upstream b { to http://b:80 }
		cache_ttl default ttl 5m
		@toB path /b*
		route @toB -> b
		@onB upstream b
		header @onB X-Served-By backend-b
	}`)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	// The scoped header must actually have compiled, or the comparison is vacuous.
	if len(p.respHeaderRules) == 0 {
		t.Fatal("test setup: no respHeaderRules compiled")
	}
	for _, path := range []string{"/b/thing", "/a/thing", "/"} {
		req := &Request{Path: path}
		want := p.EvalDeliver(req, nil, CacheStatusHit)
		up := p.EvalRequest(req).Upstream
		got := p.EvalDeliverUpstream(req, nil, CacheStatusHit, up)
		if len(want.RespHeaderOps) != len(got.RespHeaderOps) {
			t.Fatalf("%s: op count %d != %d", path, len(got.RespHeaderOps), len(want.RespHeaderOps))
		}
		for i := range want.RespHeaderOps {
			if want.RespHeaderOps[i] != got.RespHeaderOps[i] {
				t.Errorf("%s: op[%d] = %+v, want %+v", path, i, got.RespHeaderOps[i], want.RespHeaderOps[i])
			}
		}
	}
}

// TestDeliverDecisionsShared checks the F4 optimization: the CORS and Encode
// decision structs are built once at Compile and shared by pointer across calls
// (never re-allocated per HIT). Two EvalDeliver calls must return the SAME pointer.
func TestDeliverDecisionsShared(t *testing.T) {
	p, err := compileEncodeSite(t, `example.com {
		upstream b { to http://b:80 }
		encode gzip
		cors https://ok.example
		cache_ttl default ttl 5m
	}`)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	req := &Request{Path: "/"}
	d1 := p.EvalDeliver(req, nil, CacheStatusHit)
	d2 := p.EvalDeliver(req, nil, CacheStatusHit)
	if d1.Encode == nil || d2.Encode == nil {
		t.Fatal("missing EncodeDecision")
	}
	if d1.Encode != d2.Encode {
		t.Error("EncodeDecision is re-allocated per call; want a shared compile-time pointer")
	}
	if d1.CORS == nil || d2.CORS == nil {
		t.Fatal("missing CORSDecision")
	}
	if d1.CORS != d2.CORS {
		t.Error("CORSDecision is re-allocated per call; want a shared compile-time pointer")
	}
}

// TestRespCacheSpecialsSurfaced checks the F6 flag path still surfaces the four
// `+cache_*` deliver targets when they are configured (the loop is only skipped
// when hasRespCacheSpecials is false).
func TestRespCacheSpecialsSurfaced(t *testing.T) {
	p, err := compileEncodeSite(t, `example.com {
		upstream b { to http://b:80 }
		cache_ttl default ttl 5m
		header +cache_status X-Cache
		header +cache_key X-Cache-Key
		header +cache_age X-Cache-Age
		header +cache_ttl_remaining X-TTL
	}`)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	if !p.hasRespCacheSpecials {
		t.Fatal("hasRespCacheSpecials = false, want true when +cache_* directives are configured")
	}
	dec := p.EvalDeliver(&Request{Path: "/"}, http.Header{}, CacheStatusHit)
	if dec.CacheStatusHeader != "X-Cache" {
		t.Errorf("CacheStatusHeader = %q, want X-Cache", dec.CacheStatusHeader)
	}
	if dec.CacheKeyHeader != "X-Cache-Key" {
		t.Errorf("CacheKeyHeader = %q, want X-Cache-Key", dec.CacheKeyHeader)
	}
	if dec.CacheAgeHeader != "X-Cache-Age" {
		t.Errorf("CacheAgeHeader = %q, want X-Cache-Age", dec.CacheAgeHeader)
	}
	if dec.CacheTTLRemainingHeader != "X-TTL" {
		t.Errorf("CacheTTLRemainingHeader = %q, want X-TTL", dec.CacheTTLRemainingHeader)
	}

	// A site with no `+cache_*` directive has the flag clear (loop skipped).
	p2, err := compileEncodeSite(t, `example.com {
		upstream b { to http://b:80 }
		cache_ttl default ttl 5m
		header X-Static yes
	}`)
	if err != nil {
		t.Fatalf("compile p2: %v", err)
	}
	if p2.hasRespCacheSpecials {
		t.Error("hasRespCacheSpecials = true for a site with no +cache_* directive")
	}
}
