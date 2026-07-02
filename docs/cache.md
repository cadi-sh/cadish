# Two-tier cache (`internal/cache`)

The cache core is a two-tier, bounded, sharded-LRU object store. The
package is pure Go standard library — no external dependencies.

## Tiers

| Tier | Backing | For | Bounded by |
|------|---------|-----|------------|
| RAM  | memory  | small hot objects (HLS `.m3u8`, images) | total byte budget + per-object cap + process-wide in-flight budget |
| Disk | NVMe directory | large media (`.mp4`, `.ts` segments) | total byte budget |

Both tiers implement the `Tier` interface and are safe for concurrent use.
`Store` is the facade the server consumes: it owns both tiers plus a
`RouterConfig` and routes each request to the right tier.

## Routing (RAM vs disk)

`Store` chooses a tier per write from the key's extension and the (possibly
unknown) size:

1. **Always-RAM extensions** — `.m3u8 .jpg .jpeg .webp .png .gif` (case
   insensitive) — go to RAM, **unless** the size is known and exceeds the
   per-object RAM cap (`RAMMaxObjectBytes`), in which case they go to **disk** so
   a giant mislabeled playlist/image is still cached somewhere rather than dropped.
   Unknown size (`-1`) still starts in RAM, protected by the bounded writer.
2. **Other keys** whose size is known and `<= SmallObjectThreshold` go to RAM.
3. **Everything else** (large, or unknown size) goes to disk.

Reads check **RAM first, then disk** and return the first hit. `GetTier` also
reports which tier served the hit (`"ram"` / `"disk"` / `""`) for per-tier
hit-rate metrics.

> **RAM-only gotcha — chunked / unknown-length responses need a disk tier.** A
> **RAM-only** cache (`cache { ram … }` with **no** `disk` tier, so the disk budget
> is `0`) only stores objects routing rule 1 or 2 sends to RAM: **always-RAM
> extensions** and **other objects with a known `Content-Length` `<=
> SmallObjectThreshold`**. Rule 3 — **unknown-length (chunked / streamed, i.e.
> `Content-Length: -1`) or large objects** — routes to the disk tier, which on a
> RAM-only deployment has zero budget, so those responses are **cached nowhere and
> stream through uncached**. A dynamic origin that replies with `Transfer-Encoding:
> chunked` therefore gets **zero caching** on a RAM-only cadish. Correctness is
> unaffected (clients still get the right bytes), but it is easy to miss. To detect
> it, watch the **`DiskNoTierDiscards`** stat (a throttled log line — *"RAM-only
> deployment has no disk tier for this object"* — is emitted as well). To fix it,
> add a `disk` tier so unknown-length/large objects have a home, or make the origin
> send a small `Content-Length` so the response can live in RAM. (This is distinct
> from `DiskOversizeDiscards`, which counts objects too big for a *configured* disk
> tier — there the fix is raising the disk budget.)

## Sharding and eviction

Each tier is split into up to **64 independent shards** (fewer for small/test
budgets; a budget `<= 1 MiB` collapses to a single shard with exact global-LRU
semantics). Each shard has its own mutex, map, LRU list, byte counter, and an
equal slice of the tier budget (the per-shard caps sum to exactly the tier
budget). A key always maps to the same shard via an FNV-1a hash.

Because a cache **hit** moves the entry to the front of the LRU list (a write
under the lock), sharding is what keeps the hot read path from serializing on one
global mutex: unrelated keys land in different shards and don't contend.

Eviction is **per-shard approximate-LRU**: when a shard is full it evicts its own
least-recently-used entries until the new object fits. A hot object can be evicted
from its (full) shard while a colder object survives in another, emptier shard —
accepted for a hot-object cache. An object larger than its shard's cap is refused
(streams through uncached) and never wedges the shard. `Bytes()`/`Stats()` sum
lock-free atomic per-shard counters, so reporting never contends with the hot
path.

> **Sizing gotcha — the per-shard cap, not the tier budget, bounds a single
> object.** The largest object a tier can store is roughly `tier_budget /
> shard_count`, **not** the whole tier budget. With 64 shards a `disk 50MiB` tier
> gives ~64 × ~0.8 MiB shards, so a 2 MiB object exceeds its shard cap and is
> **refused — streamed through to the client uncached** (the `DiskOversizeDiscards`
> stat counts these). If you're caching media segments or other multi-MiB objects,
> size the tier so `tier_budget / shard_count` comfortably exceeds your largest
> object (or rely on the small-budget single-shard collapse only for tiny test
> budgets). This is the usual cause of "why isn't my video caching?".

## RAM OOM guard

The RAM tier bounds writes on two **process-wide** axes (never sharded):

- `RAMMaxObjectBytes` — per-object buffer cap. A writer that would exceed it
  "overflows": it frees its buffer and streams the body to the client uncached,
  never committing.
- `RAMInflightBudget` — total bytes all active RAM writers may buffer at once
  (an atomic budget charged as buffers grow, released on commit/abort). A write
  that would push the global total over budget overflows too.

Either way the **client stream is never disturbed** — overflowing writes still
report full success to the caller. These bounds stop a single huge object, or
many concurrent large ones, from OOM-killing the process.

## Persistence and restart (disk tier)

Blob content lives at `<dir>/blobs/<aa>/<bb>/<sha256(key)>` — a two-level fan-out
by the first two hex bytes of the hash (at most 65536 leaf directories) so no
single directory ever holds millions of entries. In-progress writes stream through
`<dir>/blobs/wip/` and are renamed into place on commit (a same-filesystem, atomic
rename); at startup the reaper scans **only** `wip/` for crashed-write orphans, so
boot cost is proportional to the number of orphans, not the whole cache. A small
`<dir>/blobs/.layout` marker records the blob-layout version so a normal boot skips
any directory scan entirely. Blob paths are **derived** from the key's hash, never
stored.

The index (metadata + LRU order) is persisted as **one file per shard**,
`<dir>/index-<n>.json` (`n` = shard number). A shard's file is (re)written only
when that shard changed, so index-flush cost tracks the number of *dirty* shards
rather than the total object count. Each file begins with a one-line header
carrying a CRC (CRC-32/Castagnoli) over its JSON body; on load the CRC is
recomputed and any mismatch — a torn/partial write from a power loss — drops **only
that shard's** entries instead of poisoning the whole index. Every entry is re-homed
to its shard by hash on load, so a shard-count change across restarts (a bigger or
smaller `disk` budget) still loads every object.

**Upgrade migration.** A cache written by an older build is migrated on first boot,
in two independent dimensions:

- **Blob layout** (flat `<dir>/blobs/<sha256(key)>` → fan-out): each blob is renamed
  (metadata-only, no copy) into its fan-out home, streaming the directory in bounded
  batches so memory stays flat even at millions of objects.
- **Index format** (a single legacy `<dir>/index.json` → the per-shard files): the
  old file is read, its entries distributed into the per-shard files, and the legacy
  file removed **last** — that removal is the migration commit point, so a crash
  mid-migration simply re-runs it on the next boot.

Both migrations are idempotent, preserve every servable object across the upgrade,
and are paid once. (Verified by `TestMigrateSingleIndexToPerShard`, including the
idempotent-reboot assertion.)

Index writes are **decoupled from the commit hot path**: commits/evictions set a
per-shard dirty flag, and one background goroutine flushes dirty shards at most once
per **5s** (debounced), plus a final synchronous flush of **every** shard on
`Close`. On load, every persisted entry is **re-validated against its blob's on-disk
size**; a missing or size-mismatched blob is dropped.

### Durability contract

**cadish's disk tier is a cache, not a store of record.** It is tuned for
throughput: nothing on the data path is `fsync`ed — not blobs, not index files — and
blob integrity is checked by **size only** (no per-blob content checksum). That is a
deliberate trade: a caching proxy sustaining GB/s of writes cannot afford a sync per
object, and every object is by definition re-fetchable from an origin.

What survives what:

| Event | Blobs | Index |
|---|---|---|
| **Clean shutdown** (`Close`) | Every committed blob is a fully-written, atomically-renamed file whose size matches its index entry. | `Close` force-writes every shard file, so the complete current state is on disk. |
| **Process crash** (SIGKILL, panic — no power loss) | The OS page cache survives the process, so committed blobs are intact; commit renames a blob into place only after it is fully written, so a committed blob is never partial. | At most **5s** stale. A lost index update costs a **re-fetch only** — never a stale, missing, or corrupt hit (load re-validates every blob against its recorded size). |
| **Power loss** (or a host/kernel crash that drops the page cache) | **Not guaranteed.** Un-flushed writes may be lost. A blob whose write was in flight is a `wip-` orphan, reaped at boot and never indexed. A committed blob's content matches its size unless the filesystem loses the already-renamed data (content corruption that preserves size is out of scope — integrity is size-only). | A torn (partial) shard index file fails its CRC and is dropped: **that shard's objects re-fetch** on next lookup; every other shard loads intact. |

The worst realistic outcome is therefore bounded: after a power loss, at most the
objects of any torn-index shard (plus any un-flushed recent writes) re-fetch from
the origin. Before the per-shard + CRC design, a single torn write to the one merged
`index.json` was a JSON parse error that dropped the **entire** cache index.
(Covered by `TestTornIndexWriteDetectedByCRC` and
`TestCorruptOneShardFileDropsOnlyThatShard`.)

> **Operational rule: do not put data in cadish's cache that you cannot re-fetch
> from an origin.** The disk tier trades power-loss durability for throughput by
> design. It is safe to lose — the only cost of a loss is origin re-fetches, never
> incorrect served bytes.

`Stats().DiskPersistErrors` (from `DiskTier.PersistErrors`) counts failed background
flushes; a growing value means the on-disk index is going stale (more would re-fetch
on a crash) and is worth alerting on.

## Not in this package

Request **coalescing** (single-flight on misses) lives in the server layer, not
here. This package is purely the cache store; the server wraps `Store.Get` /
`Store.Writer` with that mechanism.

## Public API

```go
// Construction
func NewStore(cfg RouterConfig) (*Store, error)
func DefaultRouterConfig(diskDir string) RouterConfig

type RouterConfig struct {
    RAMMaxBytes          int64             // total RAM tier budget
    DiskMaxBytes         int64             // total disk tier budget
    DiskDir              string            // directory backing the disk tier
    SmallObjectThreshold int64             // known-size objects <= this (non-RAM-ext) go to RAM
    RAMMaxObjectBytes    int64             // per-object RAM buffer cap (0 -> 64 MiB default)
    RAMInflightBudget    int64             // total concurrent RAM buffering (0 -> RAMMaxBytes/4; clamped <= RAMMaxBytes)
    TierExtensions       map[string]string // per-ext default placement (".mp4" -> "ram"|"disk"); a storage rule overrides
}

// Reads
func (s *Store) Get(key string) (*Reader, bool)
func (s *Store) GetTier(key string) (r *Reader, tier string, ok bool) // tier: "ram"|"disk"|""

// Writes (stream the body into the returned writer, then Commit or Abort)
func (s *Store) Writer(meta ObjectMeta) (TierWriter, error)

// Observability / lifecycle
func (s *Store) Stats() Stats
func (s *Store) Close() error

type Reader struct {           // caller MUST Close
    Meta ObjectMeta
    io.ReadCloser
}

type TierWriter interface {    // exactly one of Commit/Abort
    io.Writer
    Commit() error             // finalize into the tier (size := bytes written)
    Abort() error              // discard the partial write
}

type ObjectMeta struct {
    Key          string
    Size         int64
    ContentType  string
    ETag         string
    LastModified string
    Status       int    // cached HTTP status; 0 == 200 (negative cache entry records its 404/410)
    Tier         string // write-time placement override "ram"|"disk" (not persisted); "" == auto-route
}
func (m ObjectMeta) EffectiveStatus() int // Status, mapping the zero value to 200

type Stats struct {
    RAMObjects, DiskObjects int
    RAMBytes, DiskBytes     int64
    RAMMaxBytes             int64
    DiskMaxBytes            int64
    DiskPersistErrors       int64
    DiskOversizeDiscards    int64 // object too big for a configured disk tier
    DiskNoTierDiscards      int64 // RAM-only: chunked/large object had no tier to land in
}

var ErrNotFound = errors.New("cache: not found")
```

### Usage sketch

```go
st, err := cache.NewStore(cache.DefaultRouterConfig("/var/cache/cadish"))
if err != nil { /* ... */ }
defer st.Close()

// Write
w, _ := st.Writer(cache.ObjectMeta{Key: "p.m3u8", ContentType: "application/vnd.apple.mpegurl"})
io.Copy(w, originBody) // stream from origin
if err := w.Commit(); err != nil { _ = w.Abort() }

// Read
if r, ok := st.Get("p.m3u8"); ok {
    defer r.Close()
    io.Copy(clientWriter, r) // r.Meta has ContentType/ETag/... for response headers
}
```
