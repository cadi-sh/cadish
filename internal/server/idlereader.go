package server

import (
	"io"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"
)

// idleTimeoutReader wraps an origin response body with a stall/idle watchdog.
//
// WHY: the origin layer bounds only connection-ESTABLISHMENT phases (dial, TLS,
// response headers). Once headers arrive the body streams uncapped, and the
// per-request context only cancels on a *client* disconnect — NOT when the origin
// goes silent mid-body. A slow or black-holed origin would otherwise pin a
// goroutine, a socket and an FD indefinitely.
//
// HOW (shared-sweeper design): every Read that makes progress stamps a single
// atomic nanosecond clock — no channel, no per-stream goroutine, no timer. A SINGLE
// process-wide sweeper goroutine periodically scans registered readers and Closes
// any whose last progress is older than its idleTimeout. Closing the underlying body
// makes the blocked Read return an error, aborting both the client copy AND the
// cache write — so a stalled stream is never committed as a truncated cache hit.
//
// A non-positive idleTimeout disables the watchdog: a thin pass-through that never
// registers with the sweeper.
type idleTimeoutReader struct {
	rc  io.ReadCloser
	log *slog.Logger
	key string

	sweeper     *idleSweeper
	idleTimeout time.Duration
	// restampEvery is the minimum drift (nanoseconds) before Read re-stamps the shared
	// progress clock — a fraction of idleTimeout (timeout/8). It coarsens the per-chunk
	// atomic store so a fast stream does not ping-pong a cache line with the sweeper on
	// every Read while still keeping the stamp fresh enough that an actively-reading
	// stream is never falsely reaped (the sweeper reaps only at idleTimeout).
	restampEvery int64

	lastProgressNanos atomic.Int64
	watchdogHit       atomic.Bool

	closeOnce sync.Once
	closeErr  error
	deregOnce sync.Once
}

// newIdleTimeoutReader wraps rc so a body that stalls for idleTimeout is aborted by
// the shared sweeper. A non-positive idleTimeout (or a nil sweeper) returns a
// pass-through wrapper that registers nothing and spawns nothing.
func newIdleTimeoutReader(sw *idleSweeper, rc io.ReadCloser, idleTimeout time.Duration, log *slog.Logger, key string) *idleTimeoutReader {
	r := &idleTimeoutReader{rc: rc, log: log, key: key, idleTimeout: idleTimeout}
	if idleTimeout <= 0 || sw == nil {
		return r
	}
	r.sweeper = sw
	// Re-stamp at most once per timeout/8 of progress (see restampEvery). A tiny
	// timeout floors to 0, degrading to stamp-every-read — same as before, still correct.
	r.restampEvery = int64(idleTimeout) / 8
	r.lastProgressNanos.Store(sw.now())
	sw.register(r)
	return r
}

// Read delegates to the underlying body and, on any successful (n>0) read, stamps
// the progress clock with a single atomic store. ANY terminal error deregisters
// from the sweeper.
func (r *idleTimeoutReader) Read(p []byte) (int, error) {
	n, err := r.rc.Read(p)
	if r.sweeper != nil && n > 0 {
		// Coarse re-stamp: only write the shared progress clock once it has drifted past
		// timeout/8. The sweeper tolerates that slack (it reaps at idleTimeout), so we
		// avoid an atomic store — a write to the very line the process-wide sweeper loads
		// — on every chunk of a fast stream.
		now := r.sweeper.now()
		if now-r.lastProgressNanos.Load() >= r.restampEvery {
			r.lastProgressNanos.Store(now)
		}
	}
	if err != nil && r.sweeper != nil {
		r.deregister()
	}
	return n, err
}

// Close deregisters from the sweeper and closes the underlying body. Idempotent.
func (r *idleTimeoutReader) Close() error {
	r.deregister()
	return r.closeUnderlying()
}

func (r *idleTimeoutReader) deregister() {
	if r.sweeper == nil {
		return
	}
	r.deregOnce.Do(func() { r.sweeper.deregister(r) })
}

func (r *idleTimeoutReader) closeUnderlying() error {
	r.closeOnce.Do(func() { r.closeErr = r.rc.Close() })
	return r.closeErr
}

// stalled reports whether the sweeper reaped this reader (the body was aborted
// because the origin went idle).
func (r *idleTimeoutReader) stalled() bool { return r.watchdogHit.Load() }

// reap is called by the sweeper when this reader is past its idle deadline.
func (r *idleTimeoutReader) reap() {
	r.watchdogHit.Store(true)
	if r.log != nil {
		r.log.Warn("origin stalled", "key", r.key, "idle_timeout", r.idleTimeout.String())
	}
	r.closeUnderlying()
}

// minSweepInterval floors the scan period so a tiny per-reader timeout never makes
// the sweeper busy-spin. 250ms is fine-grained enough for a body-stall watchdog.
const minSweepInterval = 250 * time.Millisecond

// idleSweeper is the SINGLE process-wide stall watchdog shared by all
// idleTimeoutReaders. The goroutine starts lazily on the first register.
//
// The scan period is DYNAMIC: it tracks the SMALLEST active reader timeout (the
// effective min(global idle, per-upstream between_bytes) each reader was created
// with), so a tight `between_bytes 5s` is reaped close to its budget instead of
// only on the next coarse global-idle tick (finding 5). The period is recomputed
// whenever readers register/deregister and the run loop is woken to re-arm its
// timer; it is floored at minSweepInterval to avoid busy-spin.
type idleSweeper struct {
	baseInterval time.Duration // derived from the GLOBAL idle timeout (the upper bound)

	// The active reader set is SHARDED (sweepShards ways) so registering/deregistering a
	// streamed response — which every origin-streamed response does when the watchdog is
	// on — hits only ONE shard mutex instead of a single process-wide lock that
	// serialized stream setup/teardown at high concurrency. A reader is routed to a shard
	// by its pointer identity (stable for its lifetime), so register/deregister/reap for
	// a reader always hit the same shard.
	shards [sweepShards]sweepShard

	interval  atomic.Int64 // current desired scan period (nanos), read lock-free by the run loop
	startOnce sync.Once    // starts the run goroutine on first register
	stopOnce  sync.Once
	stop      chan struct{}
	wake      chan struct{} // signals the run loop to re-arm its timer
	now       func() int64
}

// sweepShards is how many independent lock domains the active reader set is split into,
// mirroring the cache tier's 64-way sharding.
const sweepShards = 64

// sweepShard is one lock domain of the sweeper: its own slice of the active set and the
// per-idleTimeout counts, plus a cached local-min timeout published lock-free so the
// global interval can be recomputed without taking every shard lock.
type sweepShard struct {
	mu     sync.Mutex
	active map[*idleTimeoutReader]struct{}
	// timeoutCounts is the count of active readers in THIS shard per idleTimeout value.
	// Its size is bounded by the DISTINCT timeout values in the config (a small
	// constant: global idle + each upstream's between_bytes), so add/remove stay
	// O(distinct timeouts), never O(active readers). Kept in lockstep with `active`.
	timeoutCounts map[time.Duration]int
	// localMin is the smallest active idleTimeout in this shard (nanos; 0 = empty),
	// published as an atomic so recomputeInterval reads every shard's contribution
	// lock-free. Updated under mu whenever the shard's distinct-timeout set changes.
	localMin atomic.Int64
}

// sweepShardIndex routes a reader to a shard by hashing its pointer identity. Low
// pointer bits are allocation-alignment zeros, so a splitmix-style mix spreads them
// before masking. Stable for the reader's lifetime.
func sweepShardIndex(r *idleTimeoutReader) uint32 {
	x := uint64(uintptr(unsafe.Pointer(r)))
	x ^= x >> 30
	x *= 0xbf58476d1ce4e5b9
	x ^= x >> 27
	return uint32(x % sweepShards)
}

// sweepInterval derives the scan period from the idle timeout: half the timeout,
// floored at minSweepInterval.
func sweepInterval(idleTimeout time.Duration) time.Duration {
	return sweepIntervalForTimeout(idleTimeout)
}

// sweepIntervalForTimeout maps an effective stall timeout to a scan period: half
// the timeout, floored at minSweepInterval so we detect a stall within ~timeout +
// half-timeout while never spinning faster than the floor. A non-positive timeout
// yields the floor.
func sweepIntervalForTimeout(timeout time.Duration) time.Duration {
	if timeout <= 0 {
		return minSweepInterval
	}
	d := timeout / 2
	if d < minSweepInterval {
		d = minSweepInterval
	}
	return d
}

func newIdleSweeper(interval time.Duration) *idleSweeper {
	if interval <= 0 {
		interval = minSweepInterval
	}
	s := &idleSweeper{
		baseInterval: interval,
		stop:         make(chan struct{}),
		wake:         make(chan struct{}, 1),
		now:          func() int64 { return time.Now().UnixNano() },
	}
	s.interval.Store(int64(interval))
	for i := range s.shards {
		s.shards[i].active = make(map[*idleTimeoutReader]struct{})
		s.shards[i].timeoutCounts = make(map[time.Duration]int)
	}
	return s
}

func (s *idleSweeper) register(r *idleTimeoutReader) {
	sh := &s.shards[sweepShardIndex(r)]
	sh.mu.Lock()
	minChanged := sh.addLocked(r)
	sh.mu.Unlock()
	s.startOnce.Do(func() { go s.run() })
	// Only recompute the global interval when THIS shard's min timeout changed (a new
	// distinct-min appeared): the common register just bumps an existing bucket count.
	if minChanged && s.recomputeInterval() {
		s.signalWake()
	}
}

func (s *idleSweeper) deregister(r *idleTimeoutReader) {
	sh := &s.shards[sweepShardIndex(r)]
	sh.mu.Lock()
	minChanged := sh.removeLocked(r)
	sh.mu.Unlock()
	if minChanged && s.recomputeInterval() {
		s.signalWake()
	}
}

// addLocked inserts r into this shard's active set and increments its timeout bucket
// EXACTLY once (idempotent if r is already present). It returns whether the shard's
// local-min timeout changed (so the caller may recompute the global interval). Caller
// holds sh.mu.
func (sh *sweepShard) addLocked(r *idleTimeoutReader) bool {
	if _, exists := sh.active[r]; exists {
		return false
	}
	sh.active[r] = struct{}{}
	sh.timeoutCounts[r.idleTimeout]++
	return sh.refreshLocalMinLocked()
}

// removeLocked deletes r from this shard's active set and decrements its timeout bucket
// EXACTLY once (no-op if r was already removed — e.g. reaped by collectStale before its
// Read errored and called deregister). Dropping a bucket to zero deletes the key so the
// map stays bounded by the live distinct-timeout set. Returns whether the shard's
// local-min changed. Caller holds sh.mu.
func (sh *sweepShard) removeLocked(r *idleTimeoutReader) bool {
	if _, ok := sh.active[r]; !ok {
		return false
	}
	delete(sh.active, r)
	if sh.timeoutCounts[r.idleTimeout] <= 1 {
		delete(sh.timeoutCounts, r.idleTimeout)
	} else {
		sh.timeoutCounts[r.idleTimeout]--
	}
	return sh.refreshLocalMinLocked()
}

// refreshLocalMinLocked recomputes this shard's smallest active timeout (O(distinct
// timeouts in the shard)) and publishes it to the localMin atomic. Returns whether it
// changed. Caller holds sh.mu.
func (sh *sweepShard) refreshLocalMinLocked() bool {
	var minTimeout time.Duration
	for d := range sh.timeoutCounts {
		if minTimeout == 0 || d < minTimeout {
			minTimeout = d
		}
	}
	if int64(minTimeout) != sh.localMin.Load() {
		sh.localMin.Store(int64(minTimeout))
		return true
	}
	return false
}

// recomputeInterval sets s.interval to the scan period for the SMALLEST active reader
// timeout across ALL shards, never exceeding the global baseInterval. It derives the
// min by reading each shard's published localMin atomic (lock-free, O(shards)), so it
// never takes a shard lock and never scans the active set. Returns true when the
// interval changed (so the run loop must re-arm).
func (s *idleSweeper) recomputeInterval() bool {
	want := s.baseInterval
	var minTimeout time.Duration
	for i := range s.shards {
		if m := time.Duration(s.shards[i].localMin.Load()); m > 0 {
			if minTimeout == 0 || m < minTimeout {
				minTimeout = m
			}
		}
	}
	if minTimeout > 0 {
		if d := sweepIntervalForTimeout(minTimeout); d < want {
			want = d
		}
	}
	if int64(want) != s.interval.Load() {
		s.interval.Store(int64(want))
		return true
	}
	return false
}

// signalWake nudges the run loop (non-blocking; the wake channel is buffered 1).
func (s *idleSweeper) signalWake() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

func (s *idleSweeper) curInterval() time.Duration {
	return time.Duration(s.interval.Load())
}

func (s *idleSweeper) run() {
	t := time.NewTimer(s.curInterval())
	defer t.Stop()
	for {
		select {
		case <-s.stop:
			return
		case <-s.wake:
			// Interval changed (a reader registered/deregistered) — re-arm.
			if !t.Stop() {
				select {
				case <-t.C:
				default:
				}
			}
			t.Reset(s.curInterval())
		case <-t.C:
			for _, r := range s.collectStale() {
				r.reap()
			}
			t.Reset(s.curInterval())
		}
	}
}

func (s *idleSweeper) collectStale() []*idleTimeoutReader {
	now := s.now()
	var stale []*idleTimeoutReader
	changed := false
	for i := range s.shards {
		sh := &s.shards[i]
		sh.mu.Lock()
		for r := range sh.active {
			if now-r.lastProgressNanos.Load() > int64(r.idleTimeout) {
				stale = append(stale, r)
				if sh.removeLocked(r) { // keep timeoutCounts in lockstep with the active set
					changed = true
				}
			}
		}
		sh.mu.Unlock()
	}
	if changed {
		s.recomputeInterval() // the run loop re-arms from curInterval right after
	}
	return stale
}

// Stop terminates the sweeper goroutine (if started). Idempotent.
func (s *idleSweeper) Stop() {
	s.stopOnce.Do(func() { close(s.stop) })
}

func (s *idleSweeper) activeLen() int {
	n := 0
	for i := range s.shards {
		s.shards[i].mu.Lock()
		n += len(s.shards[i].active)
		s.shards[i].mu.Unlock()
	}
	return n
}
