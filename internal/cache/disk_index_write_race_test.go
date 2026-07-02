package cache

import (
	"sync"
	"sync/atomic"
	"testing"
)

// TestConcurrentWriteIndexNoCorruption exercises the per-shard writeShardIndex
// serialization. Each shard file is written to a FIXED temp path (index-<n>.json.tmp) then
// renamed; the background flusher (always running), a synchronous flush from Reset(), and
// here explicit writeShardIndex calls can all target the SAME shard file concurrently.
// Without flushMu two writes interleave their os.WriteFile into one torn temp and then both
// rename it, so a concurrent reader observes a corrupt file. This test hammers many
// concurrent writeShardIndex calls on one shard together with Reset() and commits, and
// after every write re-reads the shard file through readShardIndexFile (header + CRC + JSON
// parse): any failure means a torn write escaped. Run under -race it also guards the
// Go-level safety of the shared flush path.
func TestConcurrentWriteIndexNoCorruption(t *testing.T) {
	dir := t.TempDir()
	d, err := NewDiskTier(dir, 8<<20)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()

	// A non-trivial payload so each os.WriteFile is a sizeable, interleave-prone write.
	makePayload := func(tag byte, n int) []ObjectMeta {
		metas := make([]ObjectMeta, n)
		for i := range metas {
			metas[i] = ObjectMeta{
				Key:         string([]byte{tag}) + "/segment/very/long/path/to/object/number/" + itoa(i) + ".ts",
				Size:        int64(i * 1024),
				ContentType: "video/mp2t",
				ETag:        "\"etag-" + itoa(i) + "\"",
			}
		}
		return metas
	}

	const (
		writers = 16
		iters   = 200
		// All explicit writers hammer ONE shard's file so they maximally contend on the
		// fixed temp path (the exact torn-write race). Reset() and the flusher write real
		// shard files (possibly including this one) concurrently.
		targetShard = 0
	)
	var parseFailures atomic.Int64
	var wg sync.WaitGroup

	// Writers: each repeatedly writes shard targetShard's file, then reads it back and
	// verifies header+CRC+JSON via readShardIndexFile.
	for w := 0; w < writers; w++ {
		wg.Add(1)
		go func(tag byte) {
			defer wg.Done()
			metas := makePayload(tag, 400)
			for i := 0; i < iters; i++ {
				if err := d.writeShardIndex(targetShard, metas); err != nil {
					t.Errorf("writeShardIndex: %v", err)
					return
				}
				if _, err := readShardIndexFile(d.shardIndexPath(targetShard)); err != nil {
					parseFailures.Add(1)
				}
			}
		}(byte('A' + w))
	}

	// Concurrent Reset()s: each drives flushDirtyShards -> writeShardIndex on the same fixed
	// per-shard temp paths, contending with the writers above (the flusher-vs-Reset race).
	for r := 0; r < 4; r++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < iters; i++ {
				d.Reset()
			}
		}()
	}

	// Concurrent commits keep the always-running flusher writing shard files too.
	for c := 0; c < 4; c++ {
		wg.Add(1)
		go func(seed int) {
			defer wg.Done()
			body := make([]byte, 256)
			for i := 0; i < iters; i++ {
				diskWrite(t, d, "/live/"+itoa(seed)+"/"+itoa(i)+".ts", body)
			}
		}(c)
	}

	wg.Wait()

	if n := parseFailures.Load(); n != 0 {
		t.Fatalf("observed %d corrupt/torn per-shard index reads during concurrent writeShardIndex/Reset — writeShardIndex is not serialized", n)
	}

	// Final sanity: the persisted shard file is well-formed after the storm.
	if _, err := readShardIndexFile(d.shardIndexPath(targetShard)); err != nil {
		t.Fatalf("final shard index file is not valid: %v", err)
	}
}

// itoa is a tiny allocation-light int->string for test key/tag construction.
func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	neg := i < 0
	if neg {
		i = -i
	}
	var buf [20]byte
	pos := len(buf)
	for i > 0 {
		pos--
		buf[pos] = byte('0' + i%10)
		i /= 10
	}
	if neg {
		pos--
		buf[pos] = '-'
	}
	return string(buf[pos:])
}
