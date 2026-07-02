package metrics

import (
	"sync/atomic"
	_ "unsafe" // for go:linkname to runtime.procPin/procUnpin
)

// numCounterStripes is how many cache-line-padded stripes each HOT counter is split
// into to kill false sharing. Every served request does ~5 atomic RMWs on the
// hottest counters (requests, a cache-status counter, latCount, latSumNs, and a
// latency bucket). With ONE shared atomic per counter, every core mutating it
// contends the SAME cache line and the RMW serializes on the coherency bus — the
// datapath stops scaling with cores. Striping gives each P (goroutine's current
// processor) its own line to bump, so unrelated cores never invalidate each other;
// Snapshot sums the stripes. 16 covers common core counts (a P id beyond it wraps
// mod, degrading gracefully to a shared stripe, still correct). It mirrors the
// repo's 64-way cache sharding idea applied to counters instead of maps.
const numCounterStripes = 16

// cacheLineBytes is the target false-sharing granularity. 64 bytes is the line size
// on the amd64/arm64 hosts cadish runs on; over-padding on a 128-byte-line CPU only
// wastes a little memory, never correctness.
const cacheLineBytes = 64

// paddedInt64 rounds a lone atomic.Int64 (8 bytes) up to a full cache line so two
// adjacent stripes never land on the same line and re-introduce the false sharing we
// are eliminating.
type paddedInt64 struct {
	v atomic.Int64
	_ [cacheLineBytes - 8]byte
}

// stripedCounter is a monotonic int64 split across per-P, cache-line-padded stripes.
// add() bumps the stripe for the current P (contention-free when GOMAXPROCS <=
// numCounterStripes); load() sums all stripes. Because every stripe is itself
// monotonic, the summed load is monotonic across successive Snapshots and is no more
// "torn" than the single-atomic read it replaces (a sum over independently-loaded
// atomics, exactly as Snapshot already reads independent counters).
type stripedCounter struct {
	stripes [numCounterStripes]paddedInt64
}

// add records delta on the current P's stripe. procPin bounds the goroutine to its P
// for the two instructions so the index it reads is the stripe it writes; the write
// stays atomic so a concurrent load (or a second P that wrapped onto the same stripe)
// is race-clean.
func (c *stripedCounter) add(delta int64) {
	pid := runtime_procPin()
	c.stripes[pid%numCounterStripes].v.Add(delta)
	runtime_procUnpin()
}

// load sums every stripe for a Snapshot read.
func (c *stripedCounter) load() int64 {
	var sum int64
	for i := range c.stripes {
		sum += c.stripes[i].v.Load()
	}
	return sum
}

//go:linkname runtime_procPin runtime.procPin
func runtime_procPin() int

//go:linkname runtime_procUnpin runtime.procUnpin
func runtime_procUnpin()
