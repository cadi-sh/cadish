package server

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cadi-sh/cadish/internal/metrics"
	"github.com/cadi-sh/cadish/internal/origin"
)

// bgPanicOrigin serves a cacheable body on the FIRST fetch (the foreground prime)
// and PANICS on every later fetch — i.e. on the detached stale-while-revalidate
// refresh. It models a panic reachable only on the background path.
type bgPanicOrigin struct {
	calls atomic.Int64
}

func (o *bgPanicOrigin) Fetch(ctx context.Context, req *origin.Request) (*origin.Response, error) {
	if o.calls.Add(1) == 1 {
		return &origin.Response{
			StatusCode:    http.StatusOK,
			Header:        http.Header{"Content-Type": {"text/plain"}},
			ContentLength: 1,
			Body:          io.NopCloser(strings.NewReader("v")),
		}, nil
	}
	panic("boom: injected background revalidation panic")
}

// TestBgRevalidatePanicRecovered verifies the detached SWR goroutine recovers a
// panic instead of crashing the whole process (which would kill every live
// connection). Without the recover in triggerBgFetch the panic below propagates to
// the top of the background goroutine and aborts the entire test binary. With it:
// the foreground request still serves the stale body, the panic is counted, and
// neither the concurrency semaphore nor the per-key inflight entry leaks.
func TestBgRevalidatePanicRecovered(t *testing.T) {
	clk := newFakeClock()
	m := metrics.New()
	h, _ := buildHandler(t, clk, `test.local {
	cache { ram 8MiB }
	upstream backend { to %s }
	cache_ttl default ttl 1s grace 1h
	header +cache_status X-Cache
}
`, "http://127.0.0.1:1")
	h.metrics = m
	o := &bgPanicOrigin{}
	injectOrigin(t, h, o)

	get := func() *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "http://test.local/page", nil)
		req.Host = "test.local"
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// Prime the entry (MISS -> stored, fetch #1 returns "v").
	if got := get().Header().Get("X-Cache"); got != "MISS" {
		t.Fatalf("prime X-Cache = %q, want MISS", got)
	}
	// Age it into the grace window so the next request serves stale AND fires a
	// background refresh (fetch #2 -> panics).
	clk.advance(2 * time.Second)

	rec := get()
	// Foreground must still succeed on the stale body — the client is untouched by
	// the background panic.
	if rec.Code != http.StatusOK {
		t.Fatalf("stale-served status = %d, want 200", rec.Code)
	}

	// The background fetch must have run (and panicked), been recovered (counted as an
	// internal error), and released BOTH the semaphore slot and the inflight entry.
	waitFor(t, 5*time.Second, func() bool { return o.calls.Load() >= 2 })
	waitFor(t, 5*time.Second, func() bool { return m.Snapshot().InternalErrors >= 1 })
	waitFor(t, 5*time.Second, func() bool { return len(h.bgSem) == 0 })
	waitFor(t, 5*time.Second, func() bool {
		return h.bg.inFlightLen() == 0
	})

	// The process is still alive: a subsequent request is served normally (from grace).
	if code := get().Code; code != http.StatusOK {
		t.Fatalf("post-panic request status = %d, want 200 (process survived)", code)
	}
}
