package server

import (
	"bytes"
	"compress/gzip"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// Interface honesty: the two serve-path writers must advertise io.ReaderFrom so
// io.Copy prefers them (statusRecorder → net/http sendfile/pooled buffer;
// encodeWriter → pooled buffer through the codec) instead of allocating its own.
var (
	_ io.ReaderFrom = (*statusRecorder)(nil)
	_ io.ReaderFrom = (*encodeWriter)(nil)
	_ http.Flusher  = (*statusRecorder)(nil)
	_ http.Hijacker = (*statusRecorder)(nil)
)

// TestEncodeWriterReadFromRoundTrips pins that io.Copy(ew, non-WriterTo-src) flows
// through encodeWriter.ReadFrom (the pooled-buffer codec copy) and produces a stream
// the codec can decompress back to the original — the compressed path can't splice but
// must still be correct and allocation-lean.
func TestEncodeWriterReadFromRoundTrips(t *testing.T) {
	var sink bytes.Buffer
	ew := newEncodeWriter(&sink, "gzip")
	if ew == nil {
		t.Fatal("newEncodeWriter(gzip) = nil")
	}
	payload := bytes.Repeat([]byte("compress-me-"), 5000) // 60 KB, > one buffer
	n, err := io.Copy(ew, readerOnly{bytes.NewReader(payload)})
	if err != nil {
		t.Fatalf("copy: %v", err)
	}
	if err := ew.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	if n != int64(len(payload)) {
		t.Fatalf("ReadFrom returned %d uncompressed bytes, want %d", n, len(payload))
	}
	gr, err := gzip.NewReader(&sink)
	if err != nil {
		t.Fatalf("gzip reader: %v", err)
	}
	got, err := io.ReadAll(gr)
	if err != nil {
		t.Fatalf("decompress: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatal("round-trip mismatch: decompressed bytes differ from source")
	}
}

// readerFromRW is an http.ResponseWriter that ALSO implements io.ReaderFrom (like
// net/http's *response). It records what ReadFrom received so we can assert the
// recorder delegates rather than falling back to a buffered copy, and that an
// *os.File source reaches it un-wrapped (the sendfile precondition).
type readerFromRW struct {
	hdr        http.Header
	status     int
	buf        bytes.Buffer
	readFromN  int
	gotFileSrc bool
}

func newReaderFromRW() *readerFromRW { return &readerFromRW{hdr: make(http.Header)} }

func (w *readerFromRW) Header() http.Header  { return w.hdr }
func (w *readerFromRW) WriteHeader(code int) { w.status = code }
func (w *readerFromRW) Write(p []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.buf.Write(p)
}
func (w *readerFromRW) ReadFrom(src io.Reader) (int64, error) {
	w.readFromN++
	if _, ok := src.(*os.File); ok {
		w.gotFileSrc = true
	}
	return io.Copy(&w.buf, src)
}

// TestStatusRecorderReadFromDelegates asserts statusRecorder.ReadFrom hands the copy
// to the underlying io.ReaderFrom (so net/http's sendfile/pooled-buffer path drives
// it), updating the recorded byte count and latching the status exactly as Write does.
func TestStatusRecorderReadFromDelegates(t *testing.T) {
	under := newReaderFromRW()
	rec := &statusRecorder{ResponseWriter: under, status: http.StatusOK}

	payload := bytes.Repeat([]byte("payload-"), 1000) // 8000 bytes
	// readerOnly hides bytes.Reader's own WriterTo so io.Copy prefers the dst's
	// ReaderFrom (the recorder) — the MISS/PASS-stream shape, where the origin body
	// is not a WriterTo.
	n, err := io.Copy(rec, readerOnly{bytes.NewReader(payload)})
	if err != nil {
		t.Fatalf("copy: %v", err)
	}
	if under.readFromN != 1 {
		t.Fatalf("underlying ReadFrom called %d times, want 1 (recorder did not delegate)", under.readFromN)
	}
	if n != int64(len(payload)) || rec.bytes != int64(len(payload)) {
		t.Fatalf("byte count wrong: io.Copy=%d rec.bytes=%d want %d", n, rec.bytes, len(payload))
	}
	if !bytes.Equal(under.buf.Bytes(), payload) {
		t.Fatal("delegated bytes differ from source")
	}
}

// TestStatusRecorderReadFromImpliesStatus pins that a ReadFrom before any explicit
// WriteHeader latches 200, mirroring net/http and statusRecorder.Write.
func TestStatusRecorderReadFromImpliesStatus(t *testing.T) {
	under := newReaderFromRW()
	rec := &statusRecorder{ResponseWriter: under} // no status yet

	if _, err := io.Copy(rec, strings.NewReader("hello")); err != nil {
		t.Fatal(err)
	}
	if !rec.wroteHeader || rec.status != http.StatusOK {
		t.Fatalf("ReadFrom did not latch 200: wroteHeader=%v status=%d", rec.wroteHeader, rec.status)
	}
	if under.status != http.StatusOK {
		t.Fatalf("underlying status=%d, want 200", under.status)
	}
}

// TestStatusRecorderReadFromFileUnwrapped confirms an *os.File source (a disk HIT via
// cache.Reader.WriteTo) reaches the underlying ReadFrom UN-WRAPPED — the precondition
// for net/http → (*net.TCPConn).ReadFrom → sendfile(2). Portable proof; the syscall
// itself only fires into a real socket on Linux.
func TestStatusRecorderReadFromFileUnwrapped(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "blob")
	want := bytes.Repeat([]byte("f"), 4096)
	if err := os.WriteFile(path, want, 0o644); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()

	under := newReaderFromRW()
	rec := &statusRecorder{ResponseWriter: under, status: http.StatusOK}
	rec.WriteHeader(http.StatusOK)

	if _, err := rec.ReadFrom(f); err != nil {
		t.Fatalf("ReadFrom: %v", err)
	}
	if !under.gotFileSrc {
		t.Fatal("underlying ReadFrom did not receive the *os.File un-wrapped (sendfile precondition unmet)")
	}
	if rec.bytes != int64(len(want)) {
		t.Fatalf("rec.bytes=%d want %d", rec.bytes, len(want))
	}
}

// TestDiskHitServesSendfileEndToEnd is the full-stack sendfile proof: a real Handler
// serves a disk-tier HIT to a client ResponseWriter that implements io.ReaderFrom
// (like net/http's *response). The *os.File blob must arrive at that ReadFrom
// UN-WRAPPED — that is exactly what net/http needs to reach (*net.TCPConn).ReadFrom →
// sendfile(2). Also asserts the body is byte-correct and the count is right.
func TestDiskHitServesSendfileEndToEnd(t *testing.T) {
	// A body large enough that a real deployment would splice it, with a non-encodable
	// Content-Type so no codec/transform intervenes on the serve path.
	want := bytes.Repeat([]byte("DISKBLOB!"), 200000) // ~1.7 MiB
	origin := newCountingOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "video/mp4")
		w.Header().Set("Content-Length", strconv.Itoa(len(want)))
		_, _ = w.Write(want)
	})
	body := `test.local {
    cache { ram 8MiB; disk ` + t.TempDir() + ` 256MiB }
    upstream backend { to %s }
    storage default -> disk
    cache_ttl default ttl 60s
    header +cache_status X-Cache
}
`
	h, cfg := buildHandler(t, nil, body, origin.srv.URL)

	// Prime: one MISS stores the object on the disk tier.
	if rec := do(h, "GET", "http://test.local/movie.mp4", nil); rec.Code != 200 {
		t.Fatalf("prime MISS = %d", rec.Code)
	}
	if st := cfg.Sites[0].Store.Stats(); st.DiskObjects != 1 {
		t.Fatalf("object not on disk tier: DiskObjects=%d RAMObjects=%d", st.DiskObjects, st.RAMObjects)
	}

	// Serve the HIT into a ReaderFrom-capable client writer and capture the src type.
	spy := newReaderFromRW()
	req := httptest.NewRequest("GET", "http://test.local/movie.mp4", nil)
	req.Host = "test.local"
	h.ServeHTTP(spy, req)

	if spy.status != http.StatusOK {
		t.Fatalf("HIT status = %d, want 200", spy.status)
	}
	if spy.readFromN != 1 {
		t.Fatalf("client ReadFrom called %d times, want 1 (disk HIT did not use the sendfile hand-off)", spy.readFromN)
	}
	if !spy.gotFileSrc {
		t.Fatal("disk HIT did not deliver the *os.File to ReadFrom un-wrapped — sendfile could not engage")
	}
	if !bytes.Equal(spy.buf.Bytes(), want) {
		t.Fatalf("served body wrong: got %d bytes, want %d", spy.buf.Len(), len(want))
	}
}

// writeOnlyRW is an http.ResponseWriter that is NOT an io.ReaderFrom, forcing
// statusRecorder.ReadFrom onto its pooled-buffer fallback.
type writeOnlyRW struct {
	hdr    http.Header
	status int
	buf    bytes.Buffer
}

func newWriteOnlyRW() *writeOnlyRW { return &writeOnlyRW{hdr: make(http.Header)} }

func (w *writeOnlyRW) Header() http.Header         { return w.hdr }
func (w *writeOnlyRW) WriteHeader(code int)        { w.status = code }
func (w *writeOnlyRW) Write(p []byte) (int, error) { return w.buf.Write(p) }

// TestStatusRecorderReadFromFallback pins the non-ReaderFrom fallback: correct bytes
// and count via the pooled-buffer copy (correctness must not depend on the splice).
func TestStatusRecorderReadFromFallback(t *testing.T) {
	under := newWriteOnlyRW()
	rec := &statusRecorder{ResponseWriter: under, status: http.StatusOK}

	payload := bytes.Repeat([]byte("q"), 70000) // > one 32 KiB buffer, forces loop
	n, err := io.Copy(rec, readerOnly{bytes.NewReader(payload)})
	if err != nil {
		t.Fatalf("copy: %v", err)
	}
	if n != int64(len(payload)) || rec.bytes != int64(len(payload)) {
		t.Fatalf("byte count wrong: n=%d rec.bytes=%d want %d", n, rec.bytes, len(payload))
	}
	if !bytes.Equal(under.buf.Bytes(), payload) {
		t.Fatal("fallback bytes differ from source")
	}
}

// readerOnly hides any WriterTo the wrapped reader implements, so io.Copy falls to
// the dst's ReaderFrom fast path — the streamed-origin-body shape.
type readerOnly struct{ r io.Reader }

func (o readerOnly) Read(p []byte) (int, error) { return o.r.Read(p) }

// plainDiscard is a non-ReaderFrom, non-WriterTo writer — the shape that makes a bare
// io.Copy allocate a fresh 32 KiB buffer per call (the pre-fix statusRecorder behavior,
// since embedding the interface hid the underlying ReadFrom).
type plainDiscard struct{}

func (plainDiscard) Write(p []byte) (int, error) { return len(p), nil }

// endlessZeros yields bytes without ever being a WriterTo (so io.Copy can't shortcut).
type endlessZeros struct{ remaining int }

func (e *endlessZeros) Read(p []byte) (int, error) {
	if e.remaining <= 0 {
		return 0, io.EOF
	}
	n := len(p)
	if n > e.remaining {
		n = e.remaining
	}
	for i := 0; i < n; i++ {
		p[i] = 'x'
	}
	e.remaining -= n
	return n, nil
}

// BenchmarkStreamCopyFreshBuffer is the BEFORE reference: io.Copy(dst, src) where
// neither side implements a fast interface allocates a fresh 32 KiB (32768 B) buffer
// per call — exactly what io.Copy(rec, body) did on every MISS/PASS stream before the
// recorder exposed ReadFrom. Expect ~32768 B/op, 1 alloc/op.
func BenchmarkStreamCopyFreshBuffer(b *testing.B) {
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		_, _ = io.Copy(plainDiscard{}, &endlessZeros{remaining: 256 << 10})
	}
}

// BenchmarkStreamCopyThroughRecorder is the AFTER: io.Copy(rec, body) routes through
// statusRecorder.ReadFrom → pooledCopy (the underlying writer here is not a
// ReaderFrom, mirroring a test/edge writer; a real *response uses its OWN pool). The
// 32 KiB buffer comes from copyBufPool, so steady-state allocation drops to ~0 B/op —
// the ~320 MB transient GC churn at 10k concurrent misses is eliminated.
func BenchmarkStreamCopyThroughRecorder(b *testing.B) {
	// discardResponseWriter (bench_test.go) is a non-ReaderFrom writer that throws
	// bytes away, so the copy takes statusRecorder.ReadFrom's pooled-buffer fallback
	// and the ONLY thing the benchmark can allocate is a copy buffer — which now comes
	// from copyBufPool.
	rec := &statusRecorder{ResponseWriter: newDiscardRW(), status: http.StatusOK}
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		_, _ = io.Copy(rec, &endlessZeros{remaining: 256 << 10})
	}
}
