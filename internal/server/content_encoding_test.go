package server

import (
	"bytes"
	"compress/gzip"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// gzipBytes returns a valid gzip stream for s.
func gzipBytes(s string) []byte {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	_, _ = zw.Write([]byte(s))
	_ = zw.Close()
	return buf.Bytes()
}

// TestContentEncodingReplayedOnHit is the CRITICAL regression: an origin that returns a
// Content-Encoding (the client sent Accept-Encoding, Go's transport did not auto-decompress)
// is cached as the encoded bytes. On a HIT the Content-Encoding MUST be replayed, or the
// client receives an undecodable body. ObjectMeta now carries ContentEncoding for this.
func TestContentEncodingReplayedOnHit(t *testing.T) {
	gz := gzipBytes("HELLO")
	origin := newCountingOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Header().Set("Content-Encoding", "gzip")
		w.WriteHeader(200)
		_, _ = w.Write(gz)
	})
	cfg := `test.local {
	cache { ram 64MiB }
	upstream backend { to %s }
	cache_ttl default ttl 60s
	header +cache_status X-Cache
}
`
	h, _ := buildHandler(t, nil, cfg, origin.srv.URL)
	get := func(ae string) *httptest.ResponseRecorder {
		req := httptest.NewRequest("GET", "http://test.local/p", nil)
		req.Host = "test.local"
		if ae != "" {
			req.Header.Set("Accept-Encoding", ae)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	a := get("gzip")
	if a.Header().Get("X-Cache") != "MISS" || a.Header().Get("Content-Encoding") != "gzip" {
		t.Fatalf("MISS: X-Cache=%q CE=%q, want MISS/gzip", a.Header().Get("X-Cache"), a.Header().Get("Content-Encoding"))
	}
	b := get("gzip")
	if b.Header().Get("X-Cache") != "HIT" {
		t.Fatalf("second gzip request X-Cache=%q, want HIT (encoded blob cached with Content-Length)", b.Header().Get("X-Cache"))
	}
	if b.Header().Get("Content-Encoding") != "gzip" {
		t.Errorf("HIT dropped Content-Encoding (corrupt body): CE=%q, want gzip", b.Header().Get("Content-Encoding"))
	}
	if !bytes.Equal(b.Body.Bytes(), gz) {
		t.Errorf("HIT body is not the stored gzip bytes")
	}
}

// TestContentEncodingNotServedToNonAcceptingClient: a client that does NOT accept the stored
// encoding must never be handed the encoded blob. It falls through to a fresh origin fetch
// (which negotiates this client's Accept-Encoding), so it receives a body it can read.
func TestContentEncodingNotServedToNonAcceptingClient(t *testing.T) {
	gz := gzipBytes("HELLO")
	origin := newCountingOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		// Compress only when the (forwarded) request accepts gzip; else identity.
		if ae := r.Header.Get("Accept-Encoding"); bytes.Contains([]byte(ae), []byte("gzip")) {
			w.Header().Set("Content-Encoding", "gzip")
			w.WriteHeader(200)
			_, _ = w.Write(gz)
			return
		}
		w.WriteHeader(200)
		_, _ = w.Write([]byte("HELLO"))
	})
	cfg := `test.local {
	cache { ram 64MiB }
	upstream backend { to %s }
	cache_ttl default ttl 60s
	header +cache_status X-Cache
}
`
	h, _ := buildHandler(t, nil, cfg, origin.srv.URL)
	get := func(ae string) *httptest.ResponseRecorder {
		req := httptest.NewRequest("GET", "http://test.local/p", nil)
		req.Host = "test.local"
		if ae != "" {
			req.Header.Set("Accept-Encoding", ae)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// Prime the cache with the gzip variant.
	if got := get("gzip").Header().Get("Content-Encoding"); got != "gzip" {
		t.Fatalf("priming request CE=%q, want gzip", got)
	}
	// A client that does NOT send Accept-Encoding must not be served the gzip blob.
	c := get("")
	if c.Header().Get("Content-Encoding") == "gzip" {
		t.Fatalf("non-accepting client was served the gzip blob (undecodable): CE=gzip body magic=%x", c.Body.Bytes()[:min(2, c.Body.Len())])
	}
	if c.Body.String() != "HELLO" {
		t.Errorf("non-accepting client body=%q, want decoded identity HELLO", c.Body.String())
	}
}

// TestClientAcceptsEncoding pins the exported guard's semantics — the SAME function the
// conformance reference (test/conformance) now calls, so these shapes are locked for the
// Go server, the JS interpreter mirror, and the conformance golden alike. The three bug
// shapes it regression-tests: a q=0 followed by extension params (the old parse read
// everything after "q=" to the end of the params, so `gzip;q=0;level=1` failed OPEN), a
// length-changing case fold (U+212A) desynchronizing the lowered-index/original-slice
// mix, and the RFC 9110 §5.3 joined multi-line field-value (the caller joins
// Header.Values with ", "; a first-line-only read hid later lines).
func TestClientAcceptsEncoding(t *testing.T) {
	cases := []struct {
		name   string
		ae     string
		coding string
		want   bool
	}{
		// identity / empty-header baselines.
		{"identity always ok", "", "identity", true},
		{"empty coding ok", "gzip;q=0", "", true},
		{"empty AE refuses non-identity", "", "gzip", false},
		{"plain listed", "gzip", "gzip", true},
		{"case-insensitive token", "GZip", "gzip", true},
		{"unlisted refused", "br", "gzip", false},

		// Bug shape 1: q=0 must be honored even when followed by extension params.
		{"q0 then ext param", "gzip;q=0;level=1", "gzip", false},
		{"ext param then q0", "gzip;level=1;q=0", "gzip", false},
		{"q0 star then ext", "*;q=0;level=1", "gzip", false},
		{"q0 zero variants", "gzip;q=0.000", "gzip", false},
		{"q0 long zero", "gzip;q=0.0000", "gzip", false},
		{"q0 padded zero", "gzip;q=00", "gzip", false},
		{"q0 dot-led zero", "gzip;q=.0", "gzip", false},
		{"nonzero q accepted", "gzip;q=0.5", "gzip", true},
		{"nonzero q then ext", "gzip;q=0.5;level=1", "gzip", true},
		{"q1 accepted", "gzip;q=1", "gzip", true},
		{"uppercase Q", "gzip;Q=0", "gzip", false},
		// Unparseable q fails open (the historical lenient behavior for garbage).
		{"garbage q fails open", "gzip;q=notanumber", "gzip", true},
		{"Inf q fails open", "gzip;q=Inf", "gzip", true},
		{"NaN q fails open", "gzip;q=NaN", "gzip", true},
		{"empty q fails open", "gzip;q=", "gzip", true},

		// Bug shape 2: U+212A (KELVIN SIGN) lowercases to a SHORTER byte string; the old
		// lowered-index-into-original slice misread `q=0` and failed open.
		{"kelvin param before q0", "gzip;\u212a=1;q=0", "gzip", false},
		{"kelvin param nonzero q", "gzip;\u212a=1;q=0.5", "gzip", true},

		// Bug shape 3: the joined multi-line field-value (Header.Values joined with ", ").
		{"joined lines second accepts", "br;q=0.8, gzip", "gzip", true},
		{"joined lines second refuses", "br, gzip;q=0", "gzip", false},

		// Star fallback.
		{"star accepts", "br, *", "gzip", true},
		{"star q0 refuses", "br, *;q=0", "gzip", false},
		{"explicit q0 beats star", "gzip;q=0, *", "gzip", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := ClientAcceptsEncoding(c.ae, c.coding); got != c.want {
				t.Errorf("ClientAcceptsEncoding(%q, %q) = %v, want %v", c.ae, c.coding, got, c.want)
			}
		})
	}

	// The serveFromCache call site joins ALL Accept-Encoding field lines before calling the
	// guard; pin the exact join expression it uses (RFC 9110 §5.3, ", ").
	h := http.Header{}
	h.Add("Accept-Encoding", "br;q=0.8")
	h.Add("Accept-Encoding", "gzip")
	if !ClientAcceptsEncoding(strings.Join(h.Values("Accept-Encoding"), ", "), "gzip") {
		t.Errorf("joined multi-line Accept-Encoding [br;q=0.8][gzip] should accept gzip")
	}
	h2 := http.Header{}
	h2.Add("Accept-Encoding", "br")
	h2.Add("Accept-Encoding", "gzip;q=0")
	if ClientAcceptsEncoding(strings.Join(h2.Values("Accept-Encoding"), ", "), "gzip") {
		t.Errorf("joined multi-line Accept-Encoding [br][gzip;q=0] should refuse gzip")
	}
}
