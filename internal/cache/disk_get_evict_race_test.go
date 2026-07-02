package cache

import (
	"io"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

// TestDiskTier_GetCommitEvictRace is the M3/M5 regression: it hammers ONE shard with
// concurrent Get, same-key recommit (remove→rename swap) and eviction of the same key —
// exactly the TOCTOU race the comment above DiskTier.Get describes. Get now opens the blob
// OUTSIDE the shard lock and re-validates the entry's install generation under a short
// re-lock; commit evicts under the lock but unlinks the victims' blobs outside it. This test
// asserts the fd/meta pair a hit hands out is ALWAYS internally consistent — a torn read
// (one version's blob served under another version's meta, or a blob unlinked out from under
// a live reader) would surface here as a length or content mismatch — and that the whole
// thing is clean under `go test -race` (run it with -count=10).
func TestDiskTier_GetCommitEvictRace(t *testing.T) {
	dir := t.TempDir()
	// 1 MiB collapses shardCount to a SINGLE shard (see shard.go: minShardBytes), so every
	// key lands in one lock domain — the maximally-contended shard the Get TOCTOU comment is
	// about. A blob fits the shard; the fillers below still force `key` in and out of the LRU.
	d, err := NewDiskTier(dir, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if len(d.shards) != 1 {
		t.Fatalf("want a single-shard tier to force max contention, got %d shards", len(d.shards))
	}

	const key = "hot-segment.ts"
	// Several DISTINCT versions of `key`, each a unique (size, fill-byte) pair. A torn read —
	// Get serving one version's blob under another version's meta, the exact bug M3 guards
	// against — shows up as len(body) != meta.Size or as a fill byte that disagrees with the
	// size. commit sets meta.Size = bytes written, so a consistent (fd, meta) pair always has
	// len(body) == meta.Size AND the size's expected fill byte throughout.
	type ver struct {
		body string
		b    byte
	}
	var versions []ver
	for i, sz := range []int{4096, 9001, 20000, 47000} {
		b := byte('A' + i)
		versions = append(versions, ver{body: strings.Repeat(string(b), sz), b: b})
	}
	bySize := map[int64]byte{}
	for _, v := range versions {
		bySize[int64(len(v.body))] = v.b
	}

	// Prime the key so early readers can hit.
	putTier(t, d, key, versions[0].body, "video/mp2t")

	var (
		stop  atomic.Bool
		bgWG  sync.WaitGroup // writers + evictors (run until stop)
		rdWG  sync.WaitGroup // readers (fixed iteration count)
		reads atomic.Int64
		hits  atomic.Int64
	)

	// Writers: continuously recommit `key` with rotating versions — the same-key
	// remove→rename swap the M3 guard must keep Get atomic against.
	for w := 0; w < 4; w++ {
		bgWG.Add(1)
		go func(w int) {
			defer bgWG.Done()
			i := w
			for !stop.Load() {
				soakPut(t, d, key, versions[i%len(versions)].body)
				i++
			}
		}(w)
	}

	// Evictors: commit OTHER keys into the same single shard, forcing `key` in and out of the
	// LRU so commit's eviction detach+outside-lock unlink (M5) runs concurrently with the
	// recommits and the reads.
	for e := 0; e < 3; e++ {
		bgWG.Add(1)
		go func(e int) {
			defer bgWG.Done()
			body := strings.Repeat("z", 80000)
			i := 0
			for !stop.Load() {
				soakPut(t, d, "filler-"+strconv.Itoa(e)+"-"+strconv.Itoa(i%24)+".ts", body)
				i++
			}
		}(e)
	}

	// Readers: Get(key) a fixed number of times and verify every hit is an internally
	// consistent (fd, meta) pair — never a torn read.
	const itersPerReader = 3000
	for r := 0; r < 8; r++ {
		rdWG.Add(1)
		go func() {
			defer rdWG.Done()
			for i := 0; i < itersPerReader; i++ {
				rd, ok := d.Get(key)
				reads.Add(1)
				if !ok {
					continue // momentarily evicted; a miss is a safe re-fetch, not a defect
				}
				// Snapshot meta BEFORE Close: Close returns the pooled *Reader wrapper, so
				// touching rd.Meta afterward is a use-after-free (the readerPool contract).
				size := rd.Meta.Size
				body, err := io.ReadAll(rd)
				_ = rd.Close()
				if err != nil {
					t.Errorf("read: %v", err)
					return
				}
				hits.Add(1)
				if int64(len(body)) != size {
					t.Errorf("torn read: body len %d != meta.Size %d", len(body), size)
					return
				}
				wantByte, known := bySize[int64(len(body))]
				if !known {
					t.Errorf("hit returned an unknown size %d (neither a written version)", len(body))
					return
				}
				for j := 0; j < len(body); j++ {
					if body[j] != wantByte {
						t.Errorf("torn read: byte %d = %q, want %q for size %d", j, body[j], wantByte, len(body))
						return
					}
				}
			}
		}()
	}

	rdWG.Wait()
	stop.Store(true)
	bgWG.Wait()

	// Sanity: the readers actually exercised the path (and hit at least sometimes, so the
	// consistency assertions above weren't vacuous).
	if reads.Load() == 0 {
		t.Fatal("no reads issued")
	}
	if hits.Load() == 0 {
		t.Fatal("no hits observed — the fd/meta consistency assertions never ran; test is vacuous")
	}
	t.Logf("get/commit/evict race ok: reads=%d hits=%d", reads.Load(), hits.Load())
}
