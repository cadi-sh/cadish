package server

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"sync"
	"time"
)

// statusRecorder wraps an http.ResponseWriter to capture the final status code and
// the total body bytes written, so the access log can report them after the handler
// returns. It is intentionally tiny (two integer fields, every call forwarded) to
// stay cheap on the hot path.
type statusRecorder struct {
	http.ResponseWriter
	status      int
	bytes       int64
	wroteHeader bool
}

// WriteHeader latches the status (only the first call counts, mirroring net/http).
func (s *statusRecorder) WriteHeader(code int) {
	if s.wroteHeader {
		return
	}
	s.wroteHeader = true
	s.status = code
	s.ResponseWriter.WriteHeader(code)
}

func (s *statusRecorder) Write(p []byte) (int, error) {
	if !s.wroteHeader {
		s.WriteHeader(http.StatusOK)
	}
	n, err := s.ResponseWriter.Write(p)
	s.bytes += int64(n)
	return n, err
}

// Hijack forwards to the underlying connection so the connection-upgrade
// (WebSocket / `Connection: Upgrade`) tunnel can take over the raw conn. It is
// REQUIRED: statusRecorder embeds the http.ResponseWriter *interface*, which hides
// the concrete conn's Hijack method, so without this the ReverseProxy's `101`
// hijack would fail. Every net/http server conn implements http.Hijacker.
func (s *statusRecorder) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	hj, ok := s.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, http.ErrNotSupported
	}
	return hj.Hijack()
}

// Flush forwards to the underlying Flusher so the tunnel's streaming
// (ReverseProxy FlushInterval = -1) reaches the client through the recorder.
func (s *statusRecorder) Flush() {
	if fl, ok := s.ResponseWriter.(http.Flusher); ok {
		fl.Flush()
	}
}

// copyBufPool recycles the 32 KiB scratch buffers used by the ReadFrom fallback
// and the encode writer's ReadFrom — the two serve-path copies that CANNOT resolve
// to a kernel splice (a non-ReaderFrom destination; a codec that must touch every
// byte). Borrowing from the pool keeps a streamed response from allocating a fresh
// 32 KiB buffer per copy the way a bare io.Copy(dst, src) does when neither side
// implements a fast interface. 32 KiB matches net/http's own internal copy buffer.
var copyBufPool = sync.Pool{New: func() any { b := make([]byte, 32*1024); return &b }}

// pooledCopy is io.Copy with a pooled scratch buffer instead of a freshly allocated
// one. io.CopyBuffer still honors a WriterTo src / ReaderFrom dst fast path when one
// exists (the buffer goes unused then); it only falls back to the buffered loop —
// and our pooled buffer — when neither side can splice.
func pooledCopy(dst io.Writer, src io.Reader) (int64, error) {
	bp := copyBufPool.Get().(*[]byte)
	defer copyBufPool.Put(bp)
	return io.CopyBuffer(dst, src, *bp)
}

// ReadFrom exposes net/http's optimized *response.ReadFrom through the recorder so
// io.Copy(rec, src) can splice instead of allocating. statusRecorder embeds the
// http.ResponseWriter *interface*, which hides the concrete *response's ReadFrom the
// same way it hides Flush/Hijack/WriteTo — so without this delegator EVERY serve-path
// copy that goes through the recorder loses the fast path:
//
//   - Disk HIT: cache.Reader.WriteTo hands the *os.File to rec.ReadFrom, which reaches
//     net/http's *response.ReadFrom → (*net.TCPConn).ReadFrom → sendfile(2) (a kernel
//     file→socket splice). Hidden ReadFrom ⇒ os.File.WriteTo's userspace double copy.
//   - MISS/PASS stream: io.Copy(rec, body) → rec.ReadFrom(body) → *response.ReadFrom,
//     which uses net/http's OWN pooled 32 KiB buffer. Hidden ReadFrom ⇒ io.Copy
//     allocates a FRESH 32 KiB buffer per streamed response.
//
// It updates bytes/wroteHeader exactly as Write does (a ReadFrom before any explicit
// WriteHeader implies a 200, mirroring net/http). When the underlying writer is not an
// io.ReaderFrom (a test double, or a future wrapper), it falls back to a pooled-buffer
// copy — never a fresh per-call allocation.
func (s *statusRecorder) ReadFrom(src io.Reader) (int64, error) {
	if !s.wroteHeader {
		s.WriteHeader(http.StatusOK)
	}
	var (
		n   int64
		err error
	)
	if rf, ok := s.ResponseWriter.(io.ReaderFrom); ok {
		n, err = rf.ReadFrom(src)
	} else {
		n, err = pooledCopy(s.ResponseWriter, src)
	}
	s.bytes += n
	return n, err
}

// logRequest records per-request metrics and, when a `cadish logs` consumer is
// attached, fan-outs one compact access record to the in-memory hub (D44). The
// access log is NEVER written to disk by the server — viewing/persisting is the
// consumer's job (`cadish logs > file`); D39's asyncWriter + slog file/stderr
// access-log path are retired.
//
// The hub fan-out is gated on a single atomic ("any consumer attached?"): with
// none attached, NOTHING is formatted, allocated or sent — the only cost is the
// atomic load (the Varnish-without-varnishncsa case). The record carries method,
// host, path (never the query string — signed-URL signatures are sensitive),
// status, response bytes, cache result, the upstream/cache tier that served it,
// and wall-clock duration in milliseconds.
func (h *Handler) logRequest(r *http.Request, rec *statusRecorder, info *reqInfo, dur time.Duration) {
	// Record per-request metrics first (a nil h.metrics is a no-op, so this is
	// free when no admin block is configured). This runs for EVERY request via the
	// ServeHTTP defer, capturing the final cache outcome and total wall time.
	h.metrics.IncRequest()
	h.metrics.RecordCacheStatus(info.cacheStatus)
	// A connection-upgrade (WebSocket) tunnel's wall time is the whole conversation,
	// not a request latency — exclude it from the histogram (the upgrades-active gauge
	// covers tunnels) so a long-lived WS does not skew p50/p99.
	if !info.upgraded {
		h.metrics.RecordLatency(dur)
	}

	// Zero-cost idle path: with no consumer attached (or `access_log off`), one
	// atomic load and we are done — no record built, no allocation, no syscall.
	if h.accessHub.subscriberCount() == 0 {
		return
	}
	h.accessHub.publish(accessRecord{
		Time:     h.now(),
		Method:   methodOf(r),
		Host:     r.Host,
		Path:     r.URL.Path,
		Status:   rec.status,
		Bytes:    rec.bytes,
		Cache:    info.cacheStatus,
		Upstream: info.upstream,
		DurMs:    dur.Milliseconds(),
	})
}

func methodOf(r *http.Request) string {
	if r.Method == "" {
		return http.MethodGet
	}
	return r.Method
}
