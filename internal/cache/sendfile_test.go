package cache

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"testing"
)

// readerFromSpy is an io.Writer that ALSO implements io.ReaderFrom, recording the
// concrete type handed to ReadFrom. It models net/http's *response: on a disk HIT the
// value that reaches its ReadFrom must be the *os.File itself (un-wrapped) for the
// kernel sendfile(2) splice to engage — anything else (a *cache.Reader, an io wrapper)
// forces net/http back to a userspace buffered copy. Asserting the *os.File arrives
// here is the portable proof that the disk-HIT path CAN sendfile (the syscall itself
// only fires on Linux/into a real socket, which this in-process double can't be).
type readerFromSpy struct {
	buf      bytes.Buffer
	gotFile  bool
	gotType  string
	readFrom bool
}

func (s *readerFromSpy) Write(p []byte) (int, error) { return s.buf.Write(p) }

func (s *readerFromSpy) ReadFrom(src io.Reader) (int64, error) {
	s.readFrom = true
	if _, ok := src.(*os.File); ok {
		s.gotFile = true
	}
	s.gotType = typeName(src)
	return io.Copy(&s.buf, src)
}

func typeName(v any) string {
	switch v.(type) {
	case *os.File:
		return "*os.File"
	default:
		return "other"
	}
}

// TestDiskHitWriteToReachesReadFromWithFile is the sendfile proof at the cache
// boundary: a Reader whose content is a real *os.File (the disk tier's Get shape),
// WriteTo'd into a ReaderFrom destination, must delegate via w.ReadFrom(<the *os.File>)
// so net/http's *response.ReadFrom can splice file→socket. Before the fix, (*Reader).
// WriteTo delegated to os.File.WriteTo (userspace loop) and ReadFrom never ran.
func TestDiskHitWriteToReachesReadFromWithFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "blob")
	want := bytes.Repeat([]byte("cadish-sendfile-"), 4096) // 64 KiB
	if err := os.WriteFile(path, want, 0o644); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	// newReader is exactly what DiskTier.Get hands out: the *os.File as the ReadCloser.
	r := newReader(ObjectMeta{Key: "k", Size: int64(len(want))}, f)
	defer r.Close()

	spy := &readerFromSpy{}
	// io.Copy sees (*Reader).WriteTo and calls it; WriteTo must route to spy.ReadFrom.
	n, err := io.Copy(spy, r)
	if err != nil {
		t.Fatalf("copy: %v", err)
	}
	if !spy.readFrom {
		t.Fatal("destination ReadFrom was never called — WriteTo did not hand off the file (no sendfile path)")
	}
	if !spy.gotFile {
		t.Fatalf("ReadFrom got %s, want *os.File un-wrapped (sendfile requires the raw FD)", spy.gotType)
	}
	if n != int64(len(want)) {
		t.Fatalf("copied %d bytes, want %d", n, len(want))
	}
	if !bytes.Equal(spy.buf.Bytes(), want) {
		t.Fatal("copied bytes differ from blob contents")
	}
}

// TestDiskHitWriteToFallbackNoReaderFrom pins the fallback: when the destination is
// NOT a ReaderFrom, WriteTo must still deliver every byte (via os.File.WriteTo's
// buffered loop) — correctness must never depend on the splice being available.
func TestDiskHitWriteToFallbackNoReaderFrom(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "blob")
	want := bytes.Repeat([]byte("z"), 12345)
	if err := os.WriteFile(path, want, 0o644); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	r := newReader(ObjectMeta{Key: "k", Size: int64(len(want))}, f)
	defer r.Close()

	// writerOnly hides any ReaderFrom the buffer might expose, forcing the fallback.
	var sink bytes.Buffer
	n, err := r.WriteTo(writerOnly{&sink})
	if err != nil {
		t.Fatalf("WriteTo: %v", err)
	}
	if n != int64(len(want)) || !bytes.Equal(sink.Bytes(), want) {
		t.Fatalf("fallback copy wrong: n=%d len=%d equal=%v", n, len(want), bytes.Equal(sink.Bytes(), want))
	}
}

type writerOnly struct{ w io.Writer }

func (o writerOnly) Write(p []byte) (int, error) { return o.w.Write(p) }
