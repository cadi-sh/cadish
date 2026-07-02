package cache

import (
	"bytes"
	"io"
	"testing"
)

// TestRAMHitZeroAlloc pins the warm RAM-tier HIT read path at zero allocations
// per op: the shard hash is an inline FNV-1a (no boxed hasher / no []byte(key)
// copy — F1), the content reader is recycled by bytesReaderPool, and the *Reader
// wrapper is recycled by readerPool (F3). A regression that reintroduces a
// per-HIT allocation on the hottest path (an all-hits workload) trips this.
func TestRAMHitZeroAlloc(t *testing.T) {
	s, err := NewStore(RouterConfig{
		RAMMaxBytes:          64 << 20,
		DiskMaxBytes:         64 << 20,
		DiskDir:              t.TempDir(),
		SmallObjectThreshold: 1 << 20,
		RAMMaxObjectBytes:    64 << 20,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })

	// A `.m3u8` key always routes to RAM.
	const key = "playlist/index.m3u8"
	body := bytes.Repeat([]byte("x"), 1<<10)
	w, err := s.Writer(ObjectMeta{Key: key, Size: int64(len(body)), ContentType: "application/vnd.apple.mpegurl"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(body); err != nil {
		t.Fatal(err)
	}
	if err := w.Commit(); err != nil {
		t.Fatal(err)
	}

	allocs := testing.AllocsPerRun(1000, func() {
		r, ok := s.Get(key)
		if !ok {
			t.Fatal("cache miss")
		}
		// io.Copy hands off via (*Reader).WriteTo → bytes.Reader.WriteTo (zero-copy),
		// so draining a HIT allocates nothing either.
		_, _ = io.Copy(io.Discard, r)
		_ = r.Close()
	})
	if allocs != 0 {
		t.Errorf("warm RAM HIT allocated %v/op, want 0", allocs)
	}
}
