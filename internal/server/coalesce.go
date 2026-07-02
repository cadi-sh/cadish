package server

import "sync"

// coalesceShards is how many independent lock domains the fetch coalescer and the
// background single-flight are split into, mirroring the cache tier's 64-way sharding
// (internal/cache/shard.go): a MISS took 2 acquisitions of ONE global mutex, so a herd
// of concurrent misses for DIFFERENT keys fully serialized on it. Sharding by
// hash(key)%64 spreads register/finish across 64 mutexes so unrelated keys almost never
// contend, while all operations for a GIVEN key still land on the same shard, so the
// coalescing semantics are byte-identical.
const coalesceShards = 64

// coalesceShardIndex maps a cache key to one of coalesceShards shards via the same
// inline FNV-1a the cache tier uses (no boxed hasher, no []byte(key) copy, so the hot
// MISS path allocates nothing). Deterministic and stable so every request for a key
// hits the same shard.
func coalesceShardIndex(key string) uint32 {
	const (
		offset = 2166136261
		prime  = 16777619
	)
	h := uint32(offset)
	for i := 0; i < len(key); i++ {
		h ^= uint32(key[i])
		h *= prime
	}
	return h % coalesceShards
}

// fetchCoalescer single-flights the origin fetch for a given cache key so a herd of
// concurrent requests for the SAME cold object results in ONE origin fetch (the
// thundering-herd / egress guard) instead of N.
//
// Model (deliberately simple — favour obviously-correct over clever): the FIRST
// request for a key becomes the WINNER and runs the real fetch, streaming the body
// to its own client AND populating the cache (via the serve-and-cache tee).
// Concurrent duplicate requests for the same key become WAITERS: they block on the
// winner's call until it finishes, then — only if the winner SUCCEEDED (served a
// cacheable response) — serve the now-populated object straight from cache. If the
// winner FAILED (error / 404 / non-cacheable), the waiters do NOT inherit that
// result; they fall through to run their own normal origin path, so a winner's
// failure is never masked and a real success on a retry is never suppressed.
//
// This is NOT a streaming tee to waiters: they block until the winner finished
// caching, then read from cache. That trades a little added latency on a cold-key
// herd for eliminating the duplicate origin egress, which is the whole point. If the
// winner's object isn't in cache when a waiter wakes (too big to cache, evicted),
// the waiter simply falls through to its own fetch — correctness preserved.
type fetchCoalescer struct {
	shards [coalesceShards]fetchCoalescerShard
}

// fetchCoalescerShard is one independent lock domain of the coalescer: a mutex over its
// own slice of the in-flight-winner map. A key is always routed to the same shard, so
// the winner/waiter handshake for that key is unaffected by sharding.
type fetchCoalescerShard struct {
	mu    sync.Mutex
	calls map[string]*fetchCall
}

// fetchCall is the shared state for one in-flight winner fetch. done is closed by
// the winner when its fetch+serve completes; succeeded reports whether the winner
// served a cacheable success (so waiters may read from cache) — read only AFTER
// done is closed, so no extra synchronisation is needed on it.
type fetchCall struct {
	done      chan struct{}
	succeeded bool
}

func newFetchCoalescer() *fetchCoalescer {
	c := &fetchCoalescer{}
	for i := range c.shards {
		c.shards[i].calls = make(map[string]*fetchCall)
	}
	return c
}

// shardFor returns the lock domain owning key.
func (c *fetchCoalescer) shardFor(key string) *fetchCoalescerShard {
	return &c.shards[coalesceShardIndex(key)]
}

// inFlightLen totals the in-flight winner entries across all shards (each read under
// its own shard lock). Used only by tests to assert entries register and do not leak.
func (c *fetchCoalescer) inFlightLen() int {
	n := 0
	for i := range c.shards {
		c.shards[i].mu.Lock()
		n += len(c.shards[i].calls)
		c.shards[i].mu.Unlock()
	}
	return n
}

// enter registers interest in key. When winner is true the caller is the FIRST
// in-flight request for key and MUST run the real fetch and then call
// finish(key, call, succeeded). When winner is false the caller is a WAITER and
// must wait on call.done, then inspect call.succeeded to decide whether to serve
// from cache (true) or fall through to its own path (false).
func (c *fetchCoalescer) enter(key string) (call *fetchCall, winner bool) {
	sh := c.shardFor(key)
	sh.mu.Lock()
	defer sh.mu.Unlock()
	if existing, ok := sh.calls[key]; ok {
		return existing, false
	}
	call = &fetchCall{done: make(chan struct{})}
	sh.calls[key] = call
	return call, true
}

// finish is called by the WINNER exactly once when its fetch+serve has completed. It
// records whether the fetch succeeded (so waiters may read from cache), removes the
// key from the in-flight map, and wakes all waiters by closing done.
func (c *fetchCoalescer) finish(key string, call *fetchCall, succeeded bool) {
	sh := c.shardFor(key)
	sh.mu.Lock()
	// Only delete if the map still points at THIS call; defensive guard so a stale
	// finish can't evict a newer winner's entry.
	if sh.calls[key] == call {
		delete(sh.calls, key)
	}
	sh.mu.Unlock()
	call.succeeded = succeeded
	close(call.done)
}

// singleFlight coalesces background revalidations (bgfetch): it admits at most one
// in-flight operation per key. begin reports whether the caller acquired the slot
// (it must call end when done); a caller that did not acquire it should do nothing.
type singleFlight struct {
	shards [coalesceShards]singleFlightShard
}

// singleFlightShard is one independent lock domain of the background single-flight,
// sharded by key hash exactly like the fetch coalescer so per-key admission is
// unchanged while different keys stop contending one global mutex.
type singleFlightShard struct {
	mu       sync.Mutex
	inFlight map[string]struct{}
}

func newSingleFlight() *singleFlight {
	s := &singleFlight{}
	for i := range s.shards {
		s.shards[i].inFlight = make(map[string]struct{})
	}
	return s
}

// begin acquires the slot for key, returning false if one is already in flight.
func (s *singleFlight) begin(key string) bool {
	sh := &s.shards[coalesceShardIndex(key)]
	sh.mu.Lock()
	defer sh.mu.Unlock()
	if _, ok := sh.inFlight[key]; ok {
		return false
	}
	sh.inFlight[key] = struct{}{}
	return true
}

// end releases the slot for key.
func (s *singleFlight) end(key string) {
	sh := &s.shards[coalesceShardIndex(key)]
	sh.mu.Lock()
	delete(sh.inFlight, key)
	sh.mu.Unlock()
}

// inFlightLen totals the held slots across all shards (each under its shard lock).
// Used only by tests to assert a background op registers and does not leak.
func (s *singleFlight) inFlightLen() int {
	n := 0
	for i := range s.shards {
		s.shards[i].mu.Lock()
		n += len(s.shards[i].inFlight)
		s.shards[i].mu.Unlock()
	}
	return n
}
