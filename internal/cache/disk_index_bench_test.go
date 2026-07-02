package cache

import (
	"os"
	"strconv"
	"testing"
)

// seedShardsInMemory populates the tier's in-memory index with `total` synthetic entries
// spread across its shards, WITHOUT writing any blobs (the flush path only reads the shard
// LRU/map, never the blobs). Single-goroutine setup, so no locks are needed. Used by the
// flush benchmark to isolate the index-flush cost at a high object count.
func seedShardsInMemory(d *DiskTier, total int) {
	for i := 0; i < total; i++ {
		key := "seg-" + strconv.Itoa(i) + ".ts"
		s := d.shard(key)
		el := s.lru.PushFront(key)
		s.nextGen++
		s.items[key] = &diskEntry{
			meta: ObjectMeta{Key: key, Size: 1024, ContentType: "video/mp2t", ETag: "\"e" + strconv.Itoa(i) + "\""},
			el:   el,
			gen:  s.nextGen,
		}
		s.curBytes += 1024
	}
}

// BenchmarkDiskIndexFlush measures the per-tick flush cost with a high object count.
// AllShardsDirty mirrors the OLD single-file design (every dirty tick rewrites the WHOLE
// index — work proportional to total objects); OneShardDirty is the NEW per-shard path
// (one dirty shard rewrites one small file — work proportional to the dirty-shard count).
// Both are seeded with the same 200k entries across the full 64-way split (~3.1k/shard).
func BenchmarkDiskIndexFlush(b *testing.B) {
	const total = 200_000
	const maxBytes = int64(256 << 20) // 64 shards

	newSeeded := func(b *testing.B) *DiskTier {
		dir := b.TempDir()
		d, err := NewDiskTier(dir, maxBytes)
		if err != nil {
			b.Fatal(err)
		}
		seedShardsInMemory(d, total)
		return d
	}

	// writtenBytes sums the on-disk sizes of the shards flushed by one call.
	writtenBytes := func(d *DiskTier, shards []int) float64 {
		var n int64
		for _, i := range shards {
			if fi, err := os.Stat(d.shardIndexPath(i)); err == nil {
				n += fi.Size()
			}
		}
		return float64(n)
	}

	b.Run("AllShardsDirty", func(b *testing.B) {
		d := newSeeded(b)
		defer d.Close()
		all := make([]int, len(d.shards))
		for i := range all {
			all[i] = i
		}
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			b.StopTimer()
			for _, s := range d.shards {
				s.dirty = true
			}
			b.StartTimer()
			d.flushDirtyShards()
		}
		b.StopTimer()
		b.ReportMetric(writtenBytes(d, all), "write_bytes/op")
	})

	b.Run("OneShardDirty", func(b *testing.B) {
		d := newSeeded(b)
		defer d.Close()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			b.StopTimer()
			d.shards[0].dirty = true
			b.StartTimer()
			d.flushDirtyShards()
		}
		b.StopTimer()
		b.ReportMetric(writtenBytes(d, []int{0}), "write_bytes/op")
	})
}
