package cache

import (
	"container/list"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"hash/crc32"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// blobLayoutVersion is the current on-disk blob-directory layout. v1 stored every
	// blob in ONE flat directory (<dir>/blobs/<sha256hex>), so startup had to ReadDir the
	// entire directory (millions of entries at scale) just to find a handful of crashed
	// wip- orphans — slow, memory-heavy boots plus filesystem metadata degradation. v2
	// fans blobs out two levels by the first two hex bytes of the hash
	// (<dir>/blobs/<aa>/<bb>/<sha256hex>) and isolates in-progress writes under
	// <dir>/blobs/wip/. The marker file <dir>/blobs/.layout records the version so a v2
	// boot skips the directory scan entirely and returns to O(1) beyond the wip dir. (CAD-48.)
	blobLayoutVersion = "2"
	// layoutMarkerName is the file under blobDir recording blobLayoutVersion. Its dot
	// prefix keeps it out of the sha256-hex blob namespace and marks it as metadata.
	layoutMarkerName = ".layout"
	// wipDirName is the subdirectory under blobDir holding in-progress temp blobs. The
	// startup reaper scans ONLY this directory for crashed-write orphans, so boot cost is
	// O(orphans) instead of O(all cached objects).
	wipDirName = "wip"
	// migrateBatch bounds how many top-level directory entries the v1->v2 migration reads
	// per ReadDir call so a cache with millions of flat blobs migrates with bounded memory.
	migrateBatch = 4096

	// indexFileMagic is the first token of a v3 per-shard index file's header line. The
	// index was ONE index.json (CAD-47 before): every 5s tick, if ANY shard was dirty, the
	// flusher walked EVERY shard's whole LRU under its lock and rewrote the whole file —
	// O(total objects), 300MB+ at ~1M objects, and a multi-ms serve stall per tick even on
	// clean shards. v3 splits the index into one file per shard (index-<n>.json), each
	// (re)written independently and ONLY when that shard is dirty, so flush cost is
	// proportional to the dirty-shard count and clean shards are never walked. The header
	// carries a CRC over the JSON body so a torn (power-loss) write is detected and drops
	// only THAT shard instead of poisoning the whole index via a JSON parse error. (CAD-47.)
	indexFileMagic = "cadish-disk-index/v3"
	// indexFilePrefix / indexFileSuffix bracket a per-shard index file name:
	// index-<n>.json. The glob indexFilePrefix+"*"+indexFileSuffix finds every per-shard
	// file (including ones from a larger prior shard count, which load re-homes by hash and
	// then removes) without matching the legacy single index.json (no hyphen).
	indexFilePrefix = "index-"
	indexFileSuffix = ".json"
	// legacyIndexName is the pre-v3 single merged index file. Its presence on boot triggers
	// the one-time migration to per-shard files (its removal is the migration commit point).
	legacyIndexName = "index.json"
)

// indexCRCTable is the Castagnoli CRC-32 table (hardware-accelerated on amd64/arm64) used
// to checksum each per-shard index file's JSON body. Detecting a torn index write turns a
// power-loss partial file from whole-index loss (a JSON parse error under the old single
// file) into that-shard-only loss.
var indexCRCTable = crc32.MakeTable(crc32.Castagnoli)

// migratePassCap bounds how many flat-blob (and wip-orphan) names the v1->v2 migration
// collects into its per-pass worklist before it CLOSES the directory handle and performs
// the moves. It caps migration memory (a name is ~64 bytes, so 65536 ≈ 5 MiB worst case)
// independent of cache size: a cache with millions of flat blobs is migrated across many
// bounded passes rather than one giant in-memory listing. It is a var (not a const) only
// so the migration test can lower it to force multiple passes over a small fixture.
var migratePassCap = 65536

// oversizeLogInterval rate-limits the per-shard-cap discard log (F6): a workload that
// keeps requesting objects too big for the disk tier would otherwise log on every
// commit. One line per interval is enough to make the misconfiguration observable.
const oversizeLogInterval = 30 * time.Second

// persistInterval bounds how stale the on-disk index can be relative to the
// in-memory state: a background flusher writes the index at most this often when
// dirty. With a graceful shutdown also flushing, the crash window for losing
// index updates (which only ever costs a re-fetch, never serves a stale/missing
// blob — load() re-validates every blob against its recorded size) is bounded by
// this interval.
const persistInterval = 5 * time.Second

// diskShard is one independent lock domain of the disk tier: its own mutex, map, LRU
// list and byte counter, bounded by its own slice of the tier budget. The tier holds
// shardCount(maxBytes) of these and routes each key to exactly one by hash, so reads
// (a hit does an LRU MoveToFront — a WRITE under the lock) and commits on unrelated
// keys do not contend on a single global mutex. curBytes is mirrored into an atomic so
// Bytes()/Stats() can sum across shards without taking every shard lock. dirty is
// per-shard so the flusher can tell whether ANY shard changed without scanning state.
type diskShard struct {
	mu          sync.Mutex
	maxBytes    int64
	curBytes    int64 // guarded by mu
	atomicBytes int64 // lock-free mirror of curBytes for cheap aggregation (atomic)
	items       map[string]*diskEntry
	lru         *list.List // Value = key (string), front = MRU
	dirty       bool       // this shard changed since the last successful index flush
	// nextGen sources a strictly-increasing per-shard install id stamped onto every
	// diskEntry (see diskEntry.gen). It lets Get open a blob OUTSIDE the shard lock and
	// then prove, under a short re-lock, that the entry it re-observes is the SAME install
	// it snapshotted (so the fd it holds matches that entry's meta) rather than a blob a
	// concurrent commit swapped in underneath. Guarded by mu; monotonic for the shard's
	// lifetime, so a value never repeats and identifies exactly one install. (M3.)
	nextGen uint64
}

// DiskTier is an NVMe-backed, byte-bounded, LRU cache for large media objects.
// Content lives under <dir>/blobs/<aa>/<bb>/<sha256(key)> (two-level fan-out by the
// first two hex bytes of the hash — see blobPath); in-progress writes stream through
// <dir>/blobs/wip/ before an atomic same-filesystem rename into place. Metadata + LRU
// order are persisted to per-shard index files (<dir>/index-<n>.json) so the cache
// survives a restart (a legacy single <dir>/index.json is migrated on first boot).
//
// SHARDING: the tier is split into shardCount(maxBytes) independent shards, each with
// its own mutex/map/LRU/counter and an equal slice of maxBytes (shardCaps). A key
// always maps to the same shard (shardIndex over the tier's shard count), so the hot
// read path (a cache hit does an LRU MoveToFront, i.e. a WRITE) only contends with
// other keys on the SAME shard instead of one global mutex. Eviction is therefore
// per-shard approximate-LRU (see shardCaps for the accepted consequence). The on-disk
// blob layout is UNCHANGED — sha256(key) filenames — so sharding is invisible on disk;
// only the in-memory index is partitioned.
//
// Index persistence is decoupled from the commit hot path AND partitioned per shard
// (CAD-47). At ~2 TB/day the disk tier sees a high commit rate; marshalling the whole
// index and renaming it under a lock on EVERY commit (the original design) is O(n) work
// plus lock contention on every cached object. Instead, commits/evictions set a per-shard
// dirty flag and ONE background goroutine flushes at most once per persistInterval
// (debounced), plus a final synchronous flush on Close. The index is now ONE FILE PER
// SHARD (<dir>/index-<n>.json): the flusher (re)writes a shard's file ONLY when that shard
// is dirty, copying its LRU under a short lock and marshalling+writing OUTSIDE the lock, so
// flush cost is proportional to the DIRTY-shard count — clean shards are never walked and
// never rewritten. Each file carries a header with a CRC over its JSON body, so a torn
// (power-loss) write drops only THAT shard's entries instead of poisoning the whole index.
// On load() every per-shard file is read/validated in parallel and its entries re-homed to
// the CURRENT shard by hash (so a shard-count change across restarts still loads correctly,
// exactly as the old flat list did). A legacy single index.json is migrated to per-shard
// files on first boot and then removed (that removal is the migration commit point).
type DiskTier struct {
	dir      string
	blobDir  string
	wipDir   string // <blobDir>/wip: in-progress temp blobs; the ONLY dir the reaper scans
	maxBytes int64
	shards   []*diskShard

	persistErrs int64         // atomic; count of background flush failures (observability)
	stop        chan struct{} // closed by Close to stop the flusher
	flusherDone chan struct{} // closed when the flusher goroutine exits
	closeOnce   sync.Once     // makes Close idempotent / race-free

	// flushMu serializes the per-shard index file writes. Each shard's file is persisted
	// to a FIXED temp path (index-<n>.json.tmp) then renamed, so two writes of the SAME
	// shard racing — the background flusher's periodic flush and a synchronous flush from
	// Reset()/Close() — would otherwise interleave their os.WriteFile into a corrupt temp
	// and both rename it. One global flushMu (rather than per-shard) is enough: index writes
	// happen at most every persistInterval and are tiny, so serializing them across shards
	// costs nothing measurable and keeps the invariant trivially correct. It is a leaf lock:
	// writeShardIndex holds NO shard lock (the snapshot releases the shard lock before the
	// marshal+write), so this never nests with s.mu and cannot introduce a lock-ordering
	// cycle.
	flushMu sync.Mutex

	// oversizeDiscards counts objects refused at commit because they exceed their
	// shard's cap (~DiskMaxBytes/shardCount): they stream through uncached and are
	// cached NOWHERE. Atomic so Stats() reads it lock-free. A growing value means the
	// disk tier is too small for the objects being served — worth alerting on (F6).
	oversizeDiscards int64
	// noTierDiscards counts objects refused at commit because this tier has a ZERO
	// (non-positive) budget — i.e. a RAM-only deployment with no disk tier configured.
	// The automatic size policy (pickTier) routes an unknown-length (chunked/streamed)
	// or over-the-RAM-threshold response to the disk tier; on a RAM-only box that tier
	// has no budget, so the object is cached NOWHERE and streams through uncached. This
	// is a DIFFERENT operator situation from oversizeDiscards (an object too big for a
	// REAL disk tier — "raise the disk budget"): here the fix is "add a disk tier (or
	// have the origin send a small Content-Length)", so it is counted/logged separately
	// rather than mislabeled as oversize. Atomic so Stats() reads it lock-free.
	noTierDiscards int64
	// log is an OPTIONAL observability logger. Nil (the default) keeps the tier
	// silent (the cache package owns no logger); the server attaches one via
	// SetLogger so a per-shard-cap discard is observable. It is an atomic.Pointer
	// (R33): SetLogger is re-invoked on every reload (attachStoreLoggers) on a
	// transplanted store, so a SIGHUP coinciding with an oversize commit (which reads
	// the logger under a shard lock SetLogger does not hold) would otherwise be a data
	// race. nextOversizeLog rate-limits the discard log so a flood of oversized objects
	// cannot spam the log.
	log             atomic.Pointer[slog.Logger]
	nextOversizeLog atomic.Int64 // unix-nano; next time an oversize discard may log
	nextNoTierLog   atomic.Int64 // unix-nano; next time a no-tier (RAM-only) discard may log
}

type diskEntry struct {
	meta ObjectMeta
	el   *list.Element
	// gen is this entry's unique install id (from its shard's nextGen). Get snapshots it
	// under the lock, opens the blob unlocked, then re-checks that the live entry for the
	// key still carries this same gen before serving — proving the opened fd is the blob
	// `meta` describes and not one a racing recommit swapped in. (M3.)
	gen uint64
}

// persisted is the JSON body of an index file: a flat list of ObjectMeta in MRU-first
// order. In the v3 per-shard layout each index-<n>.json holds one shard's entries; on
// load() every entry is re-homed to its CURRENT shard by hash, so the file's shard number
// is a storage detail, not an identity (a shard-count change across restarts still loads).
// It is also the body of the legacy single index.json that migrateLegacyIndex reads.
type persisted struct {
	Entries []ObjectMeta `json:"entries"`
}

// NewDiskTier opens (or creates) a disk tier rooted at dir, bounded to maxBytes.
// It loads any previously persisted index, dropping entries whose blob is missing.
func NewDiskTier(dir string, maxBytes int64) (*DiskTier, error) {
	blobDir := filepath.Join(dir, "blobs")
	// 0o700: the cache dir is private to the cadish process. A world-listable dir is
	// a cache-presence oracle — a blob filename is sha256(known-URL), so a local user
	// could probe which (often tokenized/private) URLs are cached (security review
	// #11). Blob contents are already 0600 via os.CreateTemp.
	if err := os.MkdirAll(blobDir, 0o700); err != nil {
		return nil, hintPermission(dir, err)
	}
	// In-progress writes stream into a dedicated wip/ subdir so the startup reaper scans
	// ONLY that directory for crashed-write orphans instead of the whole (potentially
	// millions-of-objects) blob tree (CAD-48). 0o700 matches blobDir: the cache dir is
	// private to the cadish process (a world-listable dir is a cache-presence oracle).
	wipDir := filepath.Join(blobDir, wipDirName)
	if err := os.MkdirAll(wipDir, 0o700); err != nil {
		return nil, hintPermission(dir, err)
	}
	n := shardCount(maxBytes)
	caps := shardCaps(maxBytes, n)
	d := &DiskTier{
		dir:         dir,
		blobDir:     blobDir,
		wipDir:      wipDir,
		maxBytes:    maxBytes,
		shards:      make([]*diskShard, n),
		stop:        make(chan struct{}),
		flusherDone: make(chan struct{}),
	}
	for i := range d.shards {
		d.shards[i] = &diskShard{
			maxBytes: caps[i],
			items:    make(map[string]*diskEntry),
			lru:      list.New(),
		}
	}
	// Bring the on-disk blob layout up to the current fan-out version (v2) BEFORE load()
	// (CAD-48). load() derives each blob's path with blobPath() (the fan-out path), so a
	// blob still sitting in the old flat v1 location must be relocated first — otherwise
	// load() would Stat the (empty) fan-out path, treat the blob as missing and drop the
	// index entry, silently dropping the entire cache across the upgrade. When the .layout
	// marker is already present this is O(1): the scan is skipped entirely.
	if err := d.ensureLayout(); err != nil {
		return nil, err
	}
	// Reap orphaned in-progress temp blobs (R01e): a mid-write crash leaves
	// os.CreateTemp(wipDir, "wip-*") files that load() never scans, never counts toward
	// DiskMaxBytes, and that never become a committed (fan-out) blob — so under a high
	// write rate they leak NVMe space without bound. Committed blobs are always renamed
	// OUT of wip/, so any file left in wip/ at startup is a dead orphan: remove them all
	// before loading. Best-effort (a transient unlink error must not block boot).
	d.reapTempBlobs()
	if err := d.load(); err != nil {
		return nil, err
	}
	go d.flushLoop()
	return d, nil
}

// layoutMarkerPath is the path of the on-disk layout-version marker under blobDir.
func (d *DiskTier) layoutMarkerPath() string { return filepath.Join(d.blobDir, layoutMarkerName) }

// writeLayoutMarker records the current layout version so subsequent boots skip the
// migration scan. Written only AFTER a successful migration (or on a fresh/already-v2
// dir), so a crash mid-migration leaves it absent and the next boot re-runs the
// idempotent migration.
func (d *DiskTier) writeLayoutMarker() error {
	return os.WriteFile(d.layoutMarkerPath(), []byte(blobLayoutVersion+"\n"), 0o600)
}

// ensureLayout brings blobDir up to the current fan-out layout (v2). If the marker file
// records the current version the layout is already v2 and this is O(1) — no directory
// scan. Otherwise the directory is either brand new (empty — nothing to migrate) or a v1
// flat layout from an older build; either way migrateFlatToFanout streams the top-level
// entries and relocates every flat blob into its <aa>/<bb>/<hash> home (removing
// crashed-write wip- orphans and leaving foreign junk in place), after which the marker
// is written so future boots skip the scan. Idempotent: a crash mid-migration leaves the
// marker unwritten, so the next boot re-runs it, and an already-relocated blob (target
// exists = same hash = same content) has its flat duplicate dropped rather than moved.
func (d *DiskTier) ensureLayout() error {
	if b, err := os.ReadFile(d.layoutMarkerPath()); err == nil {
		if strings.TrimSpace(string(b)) == blobLayoutVersion {
			return nil // already v2: skip the scan entirely (O(1) boot beyond wip)
		}
	}
	migrated, err := d.migrateFlatToFanout()
	if err != nil {
		return err
	}
	if migrated > 0 {
		// Note: at boot the observability logger is not yet attached (SetLogger runs
		// later), so this is typically silent — consistent with reapTempBlobs. It fires
		// only if a logger was pre-attached.
		if lg := d.log.Load(); lg != nil {
			lg.Info("disk cache: migrated blob layout to fan-out (v2)", "blobs_moved", migrated)
		}
	}
	return d.writeLayoutMarker()
}

// isBlobName reports whether name is a committed blob's filename: exactly 64 lowercase
// hex characters (a sha256 digest). Anything else at the top level of blobDir is a
// fan-out subdir, the wip dir, the layout marker, a wip- temp orphan, or foreign junk.
func isBlobName(name string) bool {
	if len(name) != sha256.Size*2 {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// migrateFlatToFanout relocates every flat v1 blob (<blobDir>/<hash>) into its v2 fan-out
// home (<blobDir>/<aa>/<bb>/<hash>). rename(2) within the same filesystem is a cheap
// metadata-only move that preserves the blob's inode (no data copied), so even a 1 TB
// cache survives the upgrade in one O(objects) boot rather than being dropped. Handles:
//   - already-migrated blobs (fan-out target already exists): same hash = same content, so
//     drop the flat duplicate — idempotent across a crashed prior migration.
//   - wip- temp orphans (a crashed pre-v2 write, which older builds wrote flat): remove.
//   - foreign junk (not a 64-hex blob name): leave in place and log.
//
// SCAN-UNTIL-CLEAN, MUTATE-BETWEEN-PASSES (CAD, L1). The migration both renames flat blobs
// OUT of blobDir and MkdirAlls fan-out subdirs INSIDE it. Mutating a directory while its
// getdents stream is open can invalidate the kernel's readdir cursor on ext4/xfs — entries
// are then silently skipped, so a single streaming "read a batch, move it, read the next"
// loop would drop blobs (one-time silent cache-entry loss on the upgrade boot). We never
// interleave reads with writes: each PASS opens the directory fresh, collects a BOUNDED
// worklist (up to migratePassCap flat-blob + wip-orphan names — names only, ~64 bytes each,
// so memory is capped independent of cache size), CLOSES the handle, and only THEN performs
// the moves/removes. It repeats until a full pass finds nothing left to move. Because every
// actionable entry is either renamed away or removed, each pass strictly shrinks the flat
// set, so the loop terminates; the re-scan skips the ≤256 fan-out subdirs cheaply, keeping
// total work O(objects). Foreign junk is non-actionable (never removed), so a pass that
// sees only junk + subdirs collects an empty worklist and ends the loop.
//
// The index stores keys->meta and DERIVES the blob path from the hash (blobPath), so
// migration only moves files — nothing in index.json changes.
func (d *DiskTier) migrateFlatToFanout() (int, error) {
	migrated := 0
	loggedJunk := false // log foreign files once (they persist across every pass)
	for {
		// One pass: open fresh, fill a bounded worklist WITHOUT mutating the directory.
		f, err := os.Open(d.blobDir)
		if err != nil {
			if os.IsNotExist(err) {
				return migrated, nil
			}
			return migrated, err
		}
		var blobs []string   // flat blob names to relocate into the fan-out tree
		var orphans []string // wip- crash orphans to remove
	collect:
		for {
			ents, readErr := f.ReadDir(migrateBatch)
			for _, e := range ents {
				name := e.Name()
				if e.IsDir() {
					continue // a fan-out subdir (<aa>) or the wip dir — already v2 structure
				}
				switch {
				case name == layoutMarkerName:
					// A stale/older-version marker: leave it; writeLayoutMarker overwrites.
				case strings.HasPrefix(name, "wip-"):
					orphans = append(orphans, name)
				case isBlobName(name):
					blobs = append(blobs, name)
				default:
					// Foreign/junk file: leave in place (see ensureLayout note re: logger).
					if !loggedJunk {
						if lg := d.log.Load(); lg != nil {
							lg.Info("disk cache: leaving unrecognized file in blob dir during layout migration", "name", name)
						}
					}
				}
				if len(blobs)+len(orphans) >= migratePassCap {
					break collect // worklist full — stop reading, act, then re-scan next pass
				}
			}
			if readErr != nil {
				if readErr == io.EOF {
					break
				}
				f.Close()
				return migrated, readErr
			}
			if len(ents) == 0 {
				break
			}
		}
		loggedJunk = true
		// Close the handle BEFORE any mutation so no rename/mkdir/remove races the (now
		// finished) getdents stream — the whole point of the pass structure.
		if err := f.Close(); err != nil {
			return migrated, err
		}
		if len(blobs) == 0 && len(orphans) == 0 {
			return migrated, nil // a full clean pass: nothing left to move — done
		}
		for _, name := range orphans {
			_ = os.Remove(filepath.Join(d.blobDir, name)) // crashed pre-v2 write orphan
		}
		for _, name := range blobs {
			src := filepath.Join(d.blobDir, name)
			dst := filepath.Join(d.blobDir, name[0:2], name[2:4], name)
			if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
				return migrated, err
			}
			if _, statErr := os.Stat(dst); statErr == nil {
				_ = os.Remove(src) // already migrated: same hash = same content, drop the dup
			} else if err := os.Rename(src, dst); err != nil {
				return migrated, err
			} else {
				migrated++
			}
		}
	}
}

// reapTempBlobs removes any orphaned in-progress temp blob. All writers stream into
// wipDir (<blobDir>/wip) and commit renames the finished blob OUT of it into the fan-out
// tree, so ANY file left in wipDir at startup is the residue of a write that crashed
// before commit — never a live blob. Scanning only wipDir (not the whole blob tree)
// keeps boot O(orphans) rather than O(all cached objects) (CAD-48). Best-effort: a read
// or unlink error is ignored (boot must not fail on a transient FS hiccup). Runs once at
// startup before any writer is handed out.
func (d *DiskTier) reapTempBlobs() {
	ents, err := os.ReadDir(d.wipDir)
	if err != nil {
		return
	}
	for _, e := range ents {
		if e.IsDir() {
			continue
		}
		_ = os.Remove(filepath.Join(d.wipDir, e.Name()))
	}
}

// shard returns the shard owning key.
func (d *DiskTier) shard(key string) *diskShard {
	return d.shards[shardIndex(key, len(d.shards))]
}

// flushLoop persists the index periodically when any shard is dirty, decoupling index
// I/O from the commit hot path. It exits when stop is closed.
func (d *DiskTier) flushLoop() {
	defer close(d.flusherDone)
	t := time.NewTicker(persistInterval)
	defer t.Stop()
	for {
		select {
		case <-d.stop:
			return
		case <-t.C:
			d.flushDirtyShards()
		}
	}
}

// flushDirtyShards (re)writes the index file of every shard that changed since its last
// successful flush — and ONLY those. Each shard is handled independently: under a SHORT
// lock it walks that shard's LRU into a local []ObjectMeta (MRU-first) and clears its
// dirty flag; the marshal + file write happen OUTSIDE the lock so commits/gets on the
// shard are not blocked on disk I/O. A CLEAN shard costs one lock/unlock and NO LRU walk
// (the whole point — clean shards are never walked or rewritten). On a per-shard write
// failure only THAT shard's dirty flag is re-armed (so just it retries next tick) and
// persistErrs is bumped. Used by the periodic flusher and by Reset().
func (d *DiskTier) flushDirtyShards() {
	for i, s := range d.shards {
		s.mu.Lock()
		if !s.dirty {
			s.mu.Unlock()
			continue // clean shard: no walk, no write
		}
		metas := snapshotShardLocked(s)
		s.dirty = false
		s.mu.Unlock()

		if err := d.writeShardIndex(i, metas); err != nil {
			s.mu.Lock()
			s.dirty = true // re-arm ONLY this shard so the next tick retries it
			s.mu.Unlock()
			atomic.AddInt64(&d.persistErrs, 1)
		}
	}
}

// flushAllShards force-(re)writes EVERY shard's index file regardless of its dirty flag,
// used by Close so a graceful shutdown persists the complete current state even for a
// shard whose file was never written (e.g. it went dirty and the periodic flusher never
// ran). Same short-lock snapshot + unlocked write as flushDirtyShards. On a write failure
// persistErrs is bumped (dirty re-arm is moot: Close is the last flush).
func (d *DiskTier) flushAllShards() {
	for i, s := range d.shards {
		s.mu.Lock()
		metas := snapshotShardLocked(s)
		s.dirty = false
		s.mu.Unlock()
		if err := d.writeShardIndex(i, metas); err != nil {
			atomic.AddInt64(&d.persistErrs, 1)
		}
	}
}

// snapshotShardLocked walks the shard's LRU (front = MRU) and returns a copy of every
// live entry's meta in MRU-first order. Caller holds s.mu. This is the ONLY work done
// under the shard lock during a flush — a bounded O(entries-in-this-shard) struct copy,
// no marshal and no I/O — so the serve-path stall per tick is bounded to this copy on the
// DIRTY shards only.
func snapshotShardLocked(s *diskShard) []ObjectMeta {
	metas := make([]ObjectMeta, 0, len(s.items))
	for el := s.lru.Front(); el != nil; el = el.Next() {
		k := el.Value.(string)
		if e, ok := s.items[k]; ok {
			metas = append(metas, e.meta)
		}
	}
	return metas
}

// blobPath derives the on-disk path of key's blob under the v2 fan-out layout:
// <blobDir>/<aa>/<bb>/<sha256hex>, where aa/bb are the first two hex bytes of the hash
// (2 levels x 256 = at most 65536 leaf dirs, so no single directory holds millions of
// entries). The path is DERIVED from the hash and never stored in the index, so the
// fan-out is invisible to the index format and the v1->v2 migration only moves files —
// nothing in index.json changes.
func (d *DiskTier) blobPath(k string) string {
	sum := sha256.Sum256([]byte(k))
	name := hex.EncodeToString(sum[:])
	return filepath.Join(d.blobDir, name[0:2], name[2:4], name)
}

// shardIndexPath is the on-disk path of shard idx's v3 index file: <dir>/index-<idx>.json.
func (d *DiskTier) shardIndexPath(idx int) string {
	return filepath.Join(d.dir, indexFilePrefix+strconv.Itoa(idx)+indexFileSuffix)
}

// legacyIndexPath is the pre-v3 single merged index file. Its presence on boot triggers
// the one-time migration to per-shard files.
func (d *DiskTier) legacyIndexPath() string { return filepath.Join(d.dir, legacyIndexName) }

// parseShardFileIndex extracts the shard number from a per-shard index file's base name
// (index-<n>.json), returning (n, true) on a well-formed name. Used on load to drop stale
// files whose number is >= the current shard count (residue from a larger prior split).
func parseShardFileIndex(base string) (int, bool) {
	if !strings.HasPrefix(base, indexFilePrefix) || !strings.HasSuffix(base, indexFileSuffix) {
		return 0, false
	}
	mid := base[len(indexFilePrefix) : len(base)-len(indexFileSuffix)]
	n, err := strconv.Atoi(mid)
	if err != nil || n < 0 {
		return 0, false
	}
	return n, true
}

// load reconstructs the in-memory index from disk. If the legacy single index.json is
// present it is migrated to per-shard files first (migrateLegacyIndex). Otherwise every
// per-shard index-<n>.json is read + CRC-verified + parsed IN PARALLEL, and its surviving
// entries are distributed to the CURRENT shards by hash — so a shard-count change across
// restarts still loads correctly (entries re-home exactly as the old flat list did). A
// blob that is missing or size-mismatched is dropped (and its stray file removed); a
// corrupt/torn per-shard file drops only THAT shard's entries and never fails the boot.
func (d *DiskTier) load() error {
	// A legacy single index.json takes precedence (it is authoritative and complete): its
	// presence means a v2 tier or a crashed prior migration, so migrate from it and remove
	// it. Any partial per-shard files are ignored here and overwritten by the migration.
	if _, err := os.Stat(d.legacyIndexPath()); err == nil {
		return d.migrateLegacyIndex()
	} else if !os.IsNotExist(err) {
		return err
	}

	files, err := d.listShardIndexFiles()
	if err != nil {
		return err
	}
	loaded := d.readShardFilesParallel(files)
	d.distributeLoaded(loaded)
	// Remove stale per-shard files whose number is >= the current shard count (residue from
	// a larger prior split): their entries were already re-homed above, so leaving them
	// would double-count on the next boot. Files within range are overwritten on next flush.
	for _, f := range files {
		if n, ok := parseShardFileIndex(filepath.Base(f)); ok && n >= len(d.shards) {
			_ = os.Remove(f)
		}
	}
	return nil
}

// listShardIndexFiles returns the paths of every per-shard index file under dir. A missing
// dir (nothing persisted yet) yields an empty list, not an error.
func (d *DiskTier) listShardIndexFiles() ([]string, error) {
	matches, err := filepath.Glob(filepath.Join(d.dir, indexFilePrefix+"*"+indexFileSuffix))
	if err != nil {
		return nil, err
	}
	return matches, nil
}

// readShardFilesParallel reads + CRC-verifies + JSON-parses each per-shard index file
// concurrently (bounded by GOMAXPROCS) and validates each entry's blob (Stat for
// presence + recorded size, unlinking stale blobs). It returns the surviving entries per
// file, preserving each file's on-disk (MRU-first) order. A file that is unreadable,
// fails its CRC/header, or fails to parse contributes NO entries (logged) — that shard's
// data is dropped but the boot proceeds. Only reads + per-blob Stat/Remove happen here
// (safe to parallelize: disjoint files, per-path blob ops); the in-memory shard mutation
// is done sequentially by distributeLoaded.
func (d *DiskTier) readShardFilesParallel(files []string) [][]ObjectMeta {
	out := make([][]ObjectMeta, len(files))
	if len(files) == 0 {
		return out
	}
	workers := runtime.GOMAXPROCS(0)
	if workers > len(files) {
		workers = len(files)
	}
	if workers < 1 {
		workers = 1
	}
	var wg sync.WaitGroup
	sem := make(chan struct{}, workers)
	for i, f := range files {
		wg.Add(1)
		sem <- struct{}{}
		go func(i int, f string) {
			defer wg.Done()
			defer func() { <-sem }()
			metas, err := readShardIndexFile(f)
			if err != nil {
				// Corrupt/torn/unreadable shard file: drop only this shard's entries.
				if lg := d.log.Load(); lg != nil {
					lg.Warn("disk cache: dropping unreadable/corrupt per-shard index file",
						"file", filepath.Base(f), "err", err)
				}
				return
			}
			out[i] = d.validateEntries(metas)
		}(i, f)
	}
	wg.Wait()
	return out
}

// validateEntries keeps only the metas whose blob exists at the derived fan-out path with
// the recorded size, unlinking the stray/partial blob of each dropped entry. Read-only on
// shard state (per-path blob ops only), so it is safe to run from the parallel load
// workers. Order is preserved.
func (d *DiskTier) validateEntries(metas []ObjectMeta) []ObjectMeta {
	kept := metas[:0]
	for _, m := range metas {
		bp := d.blobPath(m.Key)
		fi, err := os.Stat(bp)
		if err != nil || fi.Size() != m.Size {
			_ = os.Remove(bp) // stale/partial blob
			continue
		}
		kept = append(kept, m)
	}
	return kept
}

// distributeLoaded installs every validated entry into its CURRENT shard (by hash),
// MRU-first, deduping by key (first occurrence wins — a key can appear in two files only
// after a shard-count change, where re-homing collapses them). Runs once at startup before
// the flusher/traffic, so no lock is needed. After distribution it evicts each shard's LRU
// tail back to the shard cap (R03e): individually-fitting entries can SUM over a cap when
// the tier was reopened smaller or resharded into fewer/larger shards.
func (d *DiskTier) distributeLoaded(loaded [][]ObjectMeta) {
	for _, metas := range loaded {
		// Push in reverse so the first entry in the file (its MRU) ends up at the front.
		for i := len(metas) - 1; i >= 0; i-- {
			m := metas[i]
			s := d.shard(m.Key)
			if _, dup := s.items[m.Key]; dup {
				continue // already homed from another file (post-reshard collision)
			}
			if m.Size > s.maxBytes {
				_ = os.Remove(d.blobPath(m.Key)) // no longer fits this shard's cap
				continue
			}
			el := s.lru.PushFront(m.Key)
			s.nextGen++
			s.items[m.Key] = &diskEntry{meta: m, el: el, gen: s.nextGen}
			s.curBytes += m.Size
			atomic.StoreInt64(&s.atomicBytes, s.curBytes)
		}
	}
	for _, s := range d.shards {
		for s.curBytes > s.maxBytes {
			back := s.lru.Back()
			if back == nil {
				break
			}
			d.removeLocked(s, back.Value.(string))
		}
	}
}

// migrateLegacyIndex performs the one-time upgrade from the single index.json to per-shard
// files. It reads + parses the legacy flat list, distributes its entries into shards
// (validating blobs, re-homing by hash, evicting over-cap), force-writes EVERY shard's v3
// index file, and finally removes index.json. That removal is the migration COMMIT POINT:
// a crash before it leaves index.json in place so the next boot re-runs the (idempotent)
// migration; any partial per-shard files are overwritten. Restart persistence across the
// upgrade is the #1 acceptance criterion, so the old file is dropped ONLY after the full
// per-shard set is on disk.
func (d *DiskTier) migrateLegacyIndex() error {
	b, err := os.ReadFile(d.legacyIndexPath())
	if err != nil {
		if os.IsNotExist(err) {
			return nil // vanished between Stat and read; nothing to migrate
		}
		return err
	}
	var p persisted
	if err := json.Unmarshal(b, &p); err != nil {
		// Corrupt legacy index: consistent with the pre-existing "corrupt index -> start
		// fresh" contract, log and drop it (its blobs become orphans, exactly as before).
		if lg := d.log.Load(); lg != nil {
			lg.Warn("disk cache: legacy index.json is corrupt; starting fresh", "err", err)
		}
		return os.Remove(d.legacyIndexPath())
	}
	// Validate + distribute exactly as a normal load would, then write the full v3 set.
	d.distributeLoaded([][]ObjectMeta{d.validateEntries(p.Entries)})
	d.flushAllShards()
	// Commit point: drop the legacy file now that every shard's file is on disk.
	if err := os.Remove(d.legacyIndexPath()); err != nil && !os.IsNotExist(err) {
		return err
	}
	if lg := d.log.Load(); lg != nil {
		lg.Info("disk cache: migrated index.json to per-shard index files (v3)", "shards", len(d.shards))
	}
	return nil
}

// readShardIndexFile reads one v3 per-shard index file, verifies its header magic + CRC
// over the JSON body, and returns the parsed entries. A missing file yields (nil, nil) —
// that shard simply has no persisted entries. A malformed header, CRC mismatch, or JSON
// parse error returns an error so the caller drops ONLY that shard (never fails the boot).
func readShardIndexFile(path string) ([]ObjectMeta, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	nl := indexByte(b, '\n')
	if nl < 0 {
		return nil, fmt.Errorf("index file %s: missing header line", filepath.Base(path))
	}
	header := string(b[:nl])
	body := b[nl+1:]
	want, ok := parseIndexHeader(header)
	if !ok {
		return nil, fmt.Errorf("index file %s: bad header %q", filepath.Base(path), header)
	}
	if got := crc32.Checksum(body, indexCRCTable); got != want {
		return nil, fmt.Errorf("index file %s: crc mismatch (want %08x, got %08x) — torn write",
			filepath.Base(path), want, got)
	}
	var p persisted
	if err := json.Unmarshal(body, &p); err != nil {
		return nil, fmt.Errorf("index file %s: %w", filepath.Base(path), err)
	}
	return p.Entries, nil
}

// parseIndexHeader parses a v3 index header line ("cadish-disk-index/v3 crc32c=<hex>"),
// returning the recorded CRC and true on success.
func parseIndexHeader(header string) (uint32, bool) {
	fields := strings.Fields(header)
	if len(fields) != 2 || fields[0] != indexFileMagic {
		return 0, false
	}
	const p = "crc32c="
	if !strings.HasPrefix(fields[1], p) {
		return 0, false
	}
	v, err := strconv.ParseUint(fields[1][len(p):], 16, 32)
	if err != nil {
		return 0, false
	}
	return uint32(v), true
}

// indexByte returns the index of the first occurrence of c in b, or -1. (A tiny local
// helper to avoid pulling in bytes just for IndexByte.)
func indexByte(b []byte, c byte) int {
	for i := 0; i < len(b); i++ {
		if b[i] == c {
			return i
		}
	}
	return -1
}

// writeShardIndex marshals a shard's entries into the v3 framed format (header line with a
// CRC over the JSON body, then the body) and writes it atomically (temp file + rename).
// Safe to call without any shard lock held — it operates only on its argument. flushMu
// serializes writes so the fixed per-shard temp path (index-<idx>.json.tmp) cannot be torn
// by a concurrent flusher-tick vs Reset()/Close() write of the SAME shard.
func (d *DiskTier) writeShardIndex(idx int, metas []ObjectMeta) error {
	body, err := json.Marshal(persisted{Entries: metas})
	if err != nil {
		return err
	}
	crc := crc32.Checksum(body, indexCRCTable)
	buf := make([]byte, 0, len(indexFileMagic)+24+len(body))
	buf = append(buf, indexFileMagic...)
	buf = append(buf, " crc32c="...)
	buf = append(buf, fmt.Sprintf("%08x\n", crc)...)
	buf = append(buf, body...)

	d.flushMu.Lock()
	defer d.flushMu.Unlock()
	dst := d.shardIndexPath(idx)
	tmp := dst + ".tmp"
	// 0o600: the index lists every cached object's full URL/path + metadata, often private
	// or tokenized. Keep it readable only by the cadish process (security review #10).
	if err := os.WriteFile(tmp, buf, 0o600); err != nil {
		return err
	}
	// Atomic same-filesystem rename, but deliberately NOT fsynced: the disk tier is a
	// best-effort cache, not a store of record (durability contract: docs/cache.md). A
	// power loss can still lose or tear this just-written file; the header CRC (§ above)
	// catches a torn read on load and drops only THAT shard (its objects re-fetch),
	// instead of an fsync per flush on the write path.
	return os.Rename(tmp, dst)
}

func (d *DiskTier) Get(key string) (*Reader, bool) {
	s := d.shard(key)
	bp := d.blobPath(key)
	// M3: keep the (blocking) os.Open OFF the shard lock. The original design opened the
	// blob UNDER the shard lock to make reading e.meta and opening its blob atomic against a
	// same-key recommit (commit() does its rename of the blob under the same lock): without
	// that, a Get could open the NEW blob while carrying the OLD meta (a Content-Length lie /
	// torn body), or open in a remove→rename gap and then spuriously evict a freshly
	// committed entry. We preserve that guarantee WITHOUT holding the lock across the syscall
	// by snapshotting the entry's install identity (its gen) under a short lock, opening
	// unlocked, then RE-VALIDATING under a second short lock: the live entry must still carry
	// the same gen, which proves no commit swapped the blob in the open window. On Unix the
	// returned fd pins the inode, so a rename/unlink AFTER the re-validation cannot disturb
	// this reader. A gen mismatch (a concurrent recommit) is retried once; a persistent race
	// or a genuinely-vanished blob degrades to a miss (a safe re-fetch).
	for attempt := 0; attempt < 2; attempt++ {
		s.mu.Lock()
		e, ok := s.items[key]
		if !ok {
			s.mu.Unlock()
			return nil, false
		}
		s.lru.MoveToFront(e.el)
		meta := e.meta
		gen := e.gen
		s.mu.Unlock()

		f, err := os.Open(bp)
		if err != nil {
			// Open failed. Re-lock and evict ONLY if this exact install is still live (its
			// blob genuinely vanished underneath us). If the gen changed, a concurrent commit
			// swapped the blob — do NOT evict the fresh entry; retry the read instead.
			s.mu.Lock()
			if cur, ok := s.items[key]; ok && cur.gen == gen {
				d.removeLocked(s, key)
				s.mu.Unlock()
				return nil, false
			}
			s.mu.Unlock()
			continue
		}

		// Re-validate: the entry must still be present with the SAME gen, proving the blob we
		// just opened is the one `meta` describes (no remove→rename swap happened while we
		// were opening it). If it changed, discard this fd and retry.
		s.mu.Lock()
		if cur, ok := s.items[key]; ok && cur.gen == gen {
			s.mu.Unlock()
			return newReader(meta, f), true
		}
		s.mu.Unlock()
		_ = f.Close()
	}
	return nil, false
}

func (d *DiskTier) Writer(meta ObjectMeta) (TierWriter, error) {
	// Stream into the dedicated wip/ dir. Commit renames the finished blob OUT of wip/
	// into its fan-out home (<aa>/<bb>/<hash>) — a cross-directory but same-filesystem
	// rename, so it stays atomic. Keeping wip files in their own dir lets the startup
	// reaper scan only wip/ (CAD-48).
	tmp, err := os.CreateTemp(d.wipDir, "wip-*")
	if err != nil {
		return nil, err
	}
	return &diskWriter{tier: d, meta: meta, tmp: tmp}, nil
}

// Delete removes key from its shard (entry, blob and byte accounting) if present,
// no-op otherwise. Used for cross-tier dedup by the Store. It marks the shard dirty
// (via removeLocked) so the corrected index is persisted.
func (d *DiskTier) Delete(key string) {
	s := d.shard(key)
	s.mu.Lock()
	d.removeLocked(s, key)
	s.mu.Unlock()
}

// Reset drops every cached object from the disk tier: it removes all blob files,
// clears each shard's in-memory state, and persists an EMPTIED index so a later
// restart reloads nothing. It is the reload path's fail-safe flush when a site's
// cache-key scheme changed (config.TransplantStoresFrom): a freshly-opened cold store
// reloads the previous run's on-disk blobs, but those are keyed under the OLD recipe
// and must not be served for a key that now addresses different content. Callers
// invoke it on a store that is not yet serving; it is shard-locked regardless so it
// stays safe against the background flusher.
func (d *DiskTier) Reset() {
	for _, s := range d.shards {
		s.mu.Lock()
		keys := make([]string, 0, len(s.items))
		for k := range s.items {
			keys = append(keys, k)
		}
		for _, k := range keys {
			d.removeLocked(s, k) // removes the blob file, decrements bytes, marks dirty
		}
		s.mu.Unlock()
	}
	// Persist the emptied index now (the removals marked shards dirty) so a crash or
	// restart before the next periodic flush does not reload the just-dropped blobs. Only
	// the dirtied (i.e. previously non-empty) shards are rewritten, each to an empty file.
	d.flushDirtyShards()
}

func (d *DiskTier) Len() int {
	n := 0
	for _, s := range d.shards {
		s.mu.Lock()
		n += len(s.items)
		s.mu.Unlock()
	}
	return n
}

// Bytes sums each shard's lock-free atomic byte counter, so it does NOT acquire any
// shard lock and never contends with the hot Get/commit paths.
func (d *DiskTier) Bytes() int64 {
	var n int64
	for _, s := range d.shards {
		n += atomic.LoadInt64(&s.atomicBytes)
	}
	return n
}

// PersistErrors returns how many background index flushes have failed. A nonzero
// and growing value means the disk index is going stale (the cache still serves
// correctly, but more would be lost on a crash) — worth alerting on.
func (d *DiskTier) PersistErrors() int64 {
	return atomic.LoadInt64(&d.persistErrs)
}

// OversizeDiscards returns how many objects were refused at commit for exceeding
// their shard's cap (and thus cached nowhere, streamed through uncached). A nonzero
// and growing value means the disk tier is too small for the objects being served —
// raise DiskMaxBytes or route those objects elsewhere (F6 observability).
func (d *DiskTier) OversizeDiscards() int64 {
	return atomic.LoadInt64(&d.oversizeDiscards)
}

// NoTierDiscards returns how many objects were refused at commit because this tier
// has no budget at all (a RAM-only deployment). A nonzero and growing value means the
// origin is serving chunked/unknown-length (or over-RAM-threshold) responses that the
// automatic size policy routes to the absent disk tier, so they are cached NOWHERE —
// add a `disk` tier (cache { disk … SIZE }) or ensure the origin sends a small
// Content-Length so the response can live in RAM.
func (d *DiskTier) NoTierDiscards() int64 {
	return atomic.LoadInt64(&d.noTierDiscards)
}

// SetLogger attaches an optional observability logger. Nil keeps the tier silent
// (the default). Used by the server to surface the per-shard-cap oversize discard
// (F6) without making the cache package own a logger. It is an atomic store (R33) so a
// reload re-attaching the logger (attachStoreLoggers) races neither a concurrent
// oversize commit's read nor another reload.
func (d *DiskTier) SetLogger(log *slog.Logger) { d.log.Store(log) }

// logOversizeDiscard emits a rate-limited info log for an object refused because it
// exceeds its shard's cap. Nil-logger safe (the common path: no logger attached).
// The rate limit (oversizeLogInterval) is enforced with a single CAS on a unix-nano
// deadline so a flood of oversized objects logs at most once per interval.
func (d *DiskTier) logOversizeDiscard(key string, size, shardCap int64) {
	lg := d.log.Load()
	if lg == nil {
		return
	}
	now := time.Now().UnixNano()
	next := d.nextOversizeLog.Load()
	if now < next {
		return
	}
	if !d.nextOversizeLog.CompareAndSwap(next, now+oversizeLogInterval.Nanoseconds()) {
		return // another goroutine just logged; skip to keep it rate-limited
	}
	lg.Info("disk cache: object exceeds per-shard cap, not cached (streamed through uncached)",
		"key", key, "size", size, "shard_cap", shardCap, "tier_max", d.maxBytes,
		"total_oversize_discards", atomic.LoadInt64(&d.oversizeDiscards),
		"hint", "raise the disk tier budget (cache { disk … SIZE }) or route large objects elsewhere")
}

// logNoTierDiscard emits a rate-limited info log for an object refused because this
// tier has no budget (a RAM-only deployment, so the disk tier the size policy routed
// the object to does not exist). Nil-logger safe; rate-limited with the same single-CAS
// deadline as the oversize log (its own deadline so the two signals never throttle each
// other). The message tells the operator the response was cached NOWHERE and how to fix
// it — distinct from the "object too big for the disk tier" oversize hint.
func (d *DiskTier) logNoTierDiscard(key string, size int64) {
	lg := d.log.Load()
	if lg == nil {
		return
	}
	now := time.Now().UnixNano()
	next := d.nextNoTierLog.Load()
	if now < next {
		return
	}
	if !d.nextNoTierLog.CompareAndSwap(next, now+oversizeLogInterval.Nanoseconds()) {
		return // another goroutine just logged; skip to keep it rate-limited
	}
	lg.Info("cache: response not cached — RAM-only deployment has no disk tier for this object (streamed through uncached)",
		"key", key, "size", size,
		"total_no_tier_discards", atomic.LoadInt64(&d.noTierDiscards),
		"hint", "this is a RAM-only cache: chunked/unknown-length (or over-threshold) responses need a disk tier — add cache { disk … SIZE }, or ensure the origin sends a small Content-Length so it can live in RAM")
}

// Close stops the background flusher and writes the index one last time so a
// graceful shutdown loses nothing. Safe to call multiple times. The stop/done
// channels are never reassigned, so the flusher's reads of them never race.
func (d *DiskTier) Close() error {
	var err error
	d.closeOnce.Do(func() {
		close(d.stop)   // signal flusher to exit
		<-d.flusherDone // wait for it so no background flush races the final one
		// Force-write every shard's index file (ignoring dirty flags): a graceful shutdown
		// always persists the complete current state, even a shard the periodic flusher
		// never got to. persistErrs is bumped internally on any per-shard write failure.
		before := atomic.LoadInt64(&d.persistErrs)
		d.flushAllShards()
		if atomic.LoadInt64(&d.persistErrs) != before {
			err = fmt.Errorf("disk cache: %d shard index file(s) failed to write on close",
				atomic.LoadInt64(&d.persistErrs)-before)
		}
	})
	return err
}

// detachLocked removes an entry from the shard's in-memory index (map, LRU order and byte
// accounting) and marks the shard dirty, returning the blob path to unlink and true if an
// entry was present. It does NOT touch the filesystem: the caller can collect several
// victims under s.mu — where they are already invisible to readers — and run the blocking
// os.Remove syscalls AFTER releasing the lock, keeping unlink I/O off the shard lock domain
// (M5). Caller holds s.mu (the shard owning k).
func (d *DiskTier) detachLocked(s *diskShard, k string) (string, bool) {
	e, ok := s.items[k]
	if !ok {
		return "", false
	}
	s.curBytes -= e.meta.Size
	atomic.StoreInt64(&s.atomicBytes, s.curBytes)
	s.lru.Remove(e.el)
	delete(s.items, k)
	s.dirty = true
	return d.blobPath(k), true
}

// removeLocked deletes an entry, unlinks its blob and marks the shard dirty, all under the
// caller's shard lock. Convenience for the non-hot paths (Delete, Reset, load's over-cap
// trim, Get's vanished-blob cleanup) where unlinking under the lock is fine — the eviction
// hot path in commit() instead uses detachLocked + a deferred unlinkAll to keep os.Remove
// off the lock. Caller holds s.mu (the shard owning k).
func (d *DiskTier) removeLocked(s *diskShard, k string) {
	if p, ok := d.detachLocked(s, k); ok {
		_ = os.Remove(p)
	}
}

// unlinkAll removes each blob path, ignoring errors. Called with NO shard lock held to run
// the blocking unlink syscalls for a batch of already-detached eviction victims off the
// shard lock domain (M5).
func (d *DiskTier) unlinkAll(paths []string) {
	for _, p := range paths {
		_ = os.Remove(p)
	}
}

// commit moves a finished temp blob into place, evicting the owning shard's LRU
// entries to fit within that shard's slice of the budget. It reports whether the object
// was actually installed (false on an oversize discard) so the cross-tier dedup can tell
// a real store from a silent discard (R14).
func (d *DiskTier) commit(meta ObjectMeta, tmpPath string, n int64) (bool, error) {
	meta.Size = n
	s := d.shard(meta.Key)
	s.mu.Lock()

	// Too big for this shard's cap: discard. Mirrors the pre-sharding "too big for the
	// tier" guard — the object streams through uncached and never wedges the shard.
	// Make it OBSERVABLE (F6): count every discard and emit a rate-limited log so an
	// operator can tell a large object is being served uncached because the disk tier
	// (per-shard cap ~DiskMaxBytes/shardCount) is too small for it — previously a
	// silent `return nil`. Release the lock BEFORE unlinking the temp blob and logging
	// (M5): those don't need the shard and the unlink is a blocking syscall.
	if n > s.maxBytes {
		shardCap := s.maxBytes
		s.mu.Unlock()
		_ = os.Remove(tmpPath)
		// Distinguish two operator situations that both end in "object cached nowhere":
		//   - shardCap <= 0: this tier has NO budget at all — a RAM-only deployment. The
		//     automatic size policy routed an unknown-length/chunked (or over-threshold)
		//     response here because there is no RAM home for it, and there is no disk tier
		//     either. The fix is to ADD a disk tier (or get a Content-Length), NOT to raise
		//     a disk budget that does not exist. Signal it separately so the log/metric is
		//     accurate (a zero-cap shard only exists when DiskMaxBytes <= 0, so this branch
		//     has no false positives vs. a real disk-full discard).
		//   - shardCap > 0: a genuine oversize — the object is bigger than this (configured)
		//     disk tier's per-shard cap; raise the disk budget (F6).
		if shardCap <= 0 {
			atomic.AddInt64(&d.noTierDiscards, 1)
			d.logNoTierDiscard(meta.Key, n)
			return false, nil
		}
		atomic.AddInt64(&d.oversizeDiscards, 1)
		d.logOversizeDiscard(meta.Key, n, shardCap)
		return false, nil
	}

	// Replace any existing entry for the key: detach it from the index (byte accounting +
	// LRU) but do NOT unlink its blob here — the os.Rename below atomically overwrites the
	// blob at the SAME sha256 path, so an explicit unlink would only open a window where the
	// path is briefly missing (a concurrent lock-free Get would see ENOENT). Any reader
	// holding an fd on the old blob keeps its inode alive (Unix), so the swap is invisible.
	if _, ok := s.items[meta.Key]; ok {
		d.detachLocked(s, meta.Key)
	}

	// Evict this shard's LRU until the new object fits. Detach each victim from the index
	// UNDER the lock (so no reader can find it) and collect its blob path; the blocking
	// os.Remove syscalls run AFTER the lock is released (M5).
	var victims []string
	for s.curBytes+n > s.maxBytes {
		back := s.lru.Back()
		if back == nil {
			break
		}
		if p, ok := d.detachLocked(s, back.Value.(string)); ok {
			victims = append(victims, p)
		}
	}

	// Lazily create this key's two-level fan-out dir (<aa>/<bb>) before the rename. This
	// is the commit (miss) path, so a MkdirAll here — a no-op stat once the ~65536 leaf
	// dirs exist — is negligible and, unlike eager creation of all 65536 dirs at startup,
	// costs nothing on a cold/small cache. It sits next to the rename that is already
	// under the shard lock (CAD-50 moved os.Open/os.Remove off the lock but kept the
	// commit rename here, since the entry must be installed atomically with it).
	target := d.blobPath(meta.Key)
	if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
		s.mu.Unlock()
		_ = os.Remove(tmpPath)
		d.unlinkAll(victims) // victims were already detached from the index
		return false, err
	}
	// Atomic same-filesystem rename, deliberately NOT fsynced: the blob is now a
	// fully-written file whose size matches meta.Size, and blob integrity is size-only by
	// design (best-effort cache — durability contract: docs/cache.md). A power loss can lose
	// this write; a crash without power loss keeps it (page cache survives) and load()
	// re-validates the size, so a mismatched/absent blob is dropped and re-fetched rather
	// than served torn. No fsync on the commit hot path.
	if err := os.Rename(tmpPath, target); err != nil {
		s.mu.Unlock()
		_ = os.Remove(tmpPath)
		d.unlinkAll(victims) // victims were already detached from the index
		return false, err
	}
	el := s.lru.PushFront(meta.Key)
	s.nextGen++
	s.items[meta.Key] = &diskEntry{meta: meta, el: el, gen: s.nextGen}
	s.curBytes += n
	atomic.StoreInt64(&s.atomicBytes, s.curBytes)
	// Mark this shard dirty; the background flusher persists the merged index off the
	// hot path. A crash before the next flush at most costs a re-fetch of this object.
	s.dirty = true
	s.mu.Unlock()

	// Unlink evicted victims' blobs OUTSIDE the lock (M5). They are already removed from the
	// index, so no reader can find them; their blob paths differ from this key's, so the
	// rename above is unaffected. (Edge case: if a just-evicted victim key is RE-committed in
	// this narrow window, its fresh blob may be unlinked here — the next Get for it then
	// self-heals to a miss via the gen check, never a torn read. This is a rare, safe
	// re-fetch, consistent with the tier's "a crash costs at most a re-fetch" model.)
	d.unlinkAll(victims)
	return true, nil
}

// diskWriter streams the body to a temp file; Commit renames it into the tier.
type diskWriter struct {
	tier   *DiskTier
	meta   ObjectMeta
	tmp    *os.File
	n      int64
	stored bool // Commit actually installed the blob (false on an oversize discard)
}

func (w *diskWriter) Write(p []byte) (int, error) {
	n, err := w.tmp.Write(p)
	w.n += int64(n)
	return n, err
}

func (w *diskWriter) Commit() error {
	name := w.tmp.Name()
	if err := w.tmp.Close(); err != nil {
		_ = os.Remove(name)
		return err
	}
	stored, err := w.tier.commit(w.meta, name, w.n)
	w.stored = stored
	return err
}

// Stored reports whether Commit actually installed the blob (false on an oversize
// discard). See TierWriter.Stored.
func (w *diskWriter) Stored() bool { return w.stored }

func (w *diskWriter) Abort() error {
	name := w.tmp.Name()
	_ = w.tmp.Close()
	return os.Remove(name)
}
