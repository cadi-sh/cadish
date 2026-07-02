package cache

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// glob is a tiny test helper: the per-shard index files under dir.
func shardIndexFiles(t *testing.T, dir string) []string {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(dir, "index-*.json"))
	if err != nil {
		t.Fatal(err)
	}
	return files
}

// collapseToLegacyIndex rewrites a v3 per-shard on-disk state into a v2 single index.json
// (the legacy format): it unions every per-shard file's entries into one index.json and
// removes the per-shard files, so a subsequent boot exercises migrateLegacyIndex.
func collapseToLegacyIndex(t *testing.T, dir string) {
	t.Helper()
	var all []ObjectMeta
	for _, f := range shardIndexFiles(t, dir) {
		metas, err := readShardIndexFile(f)
		if err != nil {
			t.Fatalf("read shard file %s during collapse: %v", f, err)
		}
		all = append(all, metas...)
		if err := os.Remove(f); err != nil {
			t.Fatal(err)
		}
	}
	writeTestIndex(t, dir, all) // writes <dir>/index.json (legacy format)
}

// TestMigrateSingleIndexToPerShard is the #1 acceptance criterion: a v2 tier persisted as a
// single index.json must, on the upgrade boot, serve every still-valid object, write the
// per-shard files, remove index.json, and survive a second (idempotent) reboot with the old
// file gone.
func TestMigrateSingleIndexToPerShard(t *testing.T) {
	dir := t.TempDir()
	maxBytes := int64(64 << 20) // full 64-way split; comfortably fits all writes below
	d1, err := NewDiskTier(dir, maxBytes)
	if err != nil {
		t.Fatal(err)
	}
	const N = 300
	body := strings.Repeat("z", 800)
	keys := make([]string, N)
	for i := 0; i < N; i++ {
		keys[i] = "seg-" + strconv.Itoa(i) + ".ts"
		putTier(t, d1, keys[i], body, "video/mp2t")
	}
	wantLen := d1.Len()
	if err := d1.Close(); err != nil {
		t.Fatal(err)
	}

	// Simulate a v2 on-disk state: collapse the per-shard files into one legacy index.json.
	collapseToLegacyIndex(t, dir)
	if _, err := os.Stat(filepath.Join(dir, "index.json")); err != nil {
		t.Fatalf("precondition: legacy index.json must exist: %v", err)
	}
	if got := shardIndexFiles(t, dir); len(got) != 0 {
		t.Fatalf("precondition: no per-shard files should exist, got %v", got)
	}

	// Upgrade boot → migration.
	d2, err := NewDiskTier(dir, maxBytes)
	if err != nil {
		t.Fatalf("upgrade boot failed: %v", err)
	}
	// Legacy file removed (the migration commit point); per-shard files written.
	if _, err := os.Stat(filepath.Join(dir, "index.json")); !os.IsNotExist(err) {
		t.Fatalf("legacy index.json not removed after migration (err=%v)", err)
	}
	if got := shardIndexFiles(t, dir); len(got) == 0 {
		t.Fatal("no per-shard index files written by migration")
	}
	if got := d2.Len(); got != wantLen {
		t.Fatalf("after migration Len = %d, want %d", got, wantLen)
	}
	for _, k := range keys {
		got, _, ok := getTier(t, d2, k)
		if !ok || got != body {
			t.Fatalf("%s missing/corrupt after migration: ok=%v", k, ok)
		}
	}
	if err := d2.Close(); err != nil {
		t.Fatal(err)
	}

	// Idempotent reboot: no legacy file, load straight from the per-shard files.
	d3, err := NewDiskTier(dir, maxBytes)
	if err != nil {
		t.Fatal(err)
	}
	defer d3.Close()
	if _, err := os.Stat(filepath.Join(dir, "index.json")); !os.IsNotExist(err) {
		t.Fatalf("legacy index.json reappeared on second boot (err=%v)", err)
	}
	if got := d3.Len(); got != wantLen {
		t.Fatalf("after idempotent reboot Len = %d, want %d", got, wantLen)
	}
	for _, k := range keys {
		if _, _, ok := getTier(t, d3, k); !ok {
			t.Fatalf("%s lost across idempotent reboot", k)
		}
	}
}

// TestCorruptOneShardFileDropsOnlyThatShard: a garbled (bad-header) per-shard index file
// must drop ONLY that shard's entries and never fail the boot — the strict improvement over
// the single-file design where one parse error lost the whole cache index.
func TestCorruptOneShardFileDropsOnlyThatShard(t *testing.T) {
	dir := t.TempDir()
	maxBytes := int64(64 << 20)
	d, err := NewDiskTier(dir, maxBytes)
	if err != nil {
		t.Fatal(err)
	}
	if len(d.shards) < 2 {
		t.Fatalf("need a multi-shard tier, got %d", len(d.shards))
	}
	n := len(d.shards)
	const N = 500
	body := strings.Repeat("q", 700)
	keys := make([]string, N)
	for i := 0; i < N; i++ {
		keys[i] = "obj-" + strconv.Itoa(i) + ".ts"
		putTier(t, d, keys[i], body, "video/mp2t")
	}
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}

	// Corrupt shard 0's file with non-header garbage (no newline → "missing header line").
	victim := 0
	if err := os.WriteFile(d.shardIndexPath(victim), []byte("garbage-not-a-valid-header"), 0o600); err != nil {
		t.Fatal(err)
	}

	d2, err := NewDiskTier(dir, maxBytes)
	if err != nil {
		t.Fatalf("boot with one corrupt shard file must succeed, got: %v", err)
	}
	defer d2.Close()

	victimKeys, otherKeys := 0, 0
	lostVictim, servedOther := 0, 0
	for _, k := range keys {
		inVictim := shardIndex(k, n) == victim
		_, _, ok := getTier(t, d2, k)
		if inVictim {
			victimKeys++
			if !ok {
				lostVictim++
			}
		} else {
			otherKeys++
			if ok {
				servedOther++
			}
		}
	}
	if victimKeys == 0 {
		t.Fatal("test setup: no keys hashed to the corrupted shard")
	}
	// Every key in the corrupted shard is gone; every key elsewhere still serves.
	if lostVictim != victimKeys {
		t.Errorf("corrupted shard: %d/%d victim keys lost, want all lost", lostVictim, victimKeys)
	}
	if servedOther != otherKeys {
		t.Errorf("other shards: %d/%d keys served, want all served (corruption bled across shards)", servedOther, otherKeys)
	}
}

// TestTornIndexWriteDetectedByCRC: flipping one byte of a shard file's JSON body makes the
// per-file CRC mismatch, so load drops that shard (here the only shard) rather than serving
// a torn index — and the boot still succeeds.
func TestTornIndexWriteDetectedByCRC(t *testing.T) {
	dir := t.TempDir()
	maxBytes := int64(512 << 10) // < 1 MiB → a single shard, so the whole index is one file
	d, err := NewDiskTier(dir, maxBytes)
	if err != nil {
		t.Fatal(err)
	}
	if len(d.shards) != 1 {
		t.Fatalf("expected a single-shard tier, got %d", len(d.shards))
	}
	for i := 0; i < 5; i++ {
		putTier(t, d, "seg-"+strconv.Itoa(i)+".ts", strings.Repeat("a", 64), "video/mp2t")
	}
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}

	path := d.shardIndexPath(0)
	// Sanity: the intact file reads back cleanly (header + CRC + JSON all valid).
	if _, err := readShardIndexFile(path); err != nil {
		t.Fatalf("intact shard file must read cleanly: %v", err)
	}

	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	nl := indexByte(b, '\n')
	if nl < 0 || nl+1 >= len(b) {
		t.Fatalf("shard file has no JSON body to corrupt (len=%d, nl=%d)", len(b), nl)
	}
	b[nl+1] ^= 0xFF // flip a byte in the body; header (with the recorded CRC) untouched
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	// The torn body must now fail the CRC check.
	if _, err := readShardIndexFile(path); err == nil {
		t.Fatal("expected a CRC/parse error after flipping a body byte, got nil")
	}

	d2, err := NewDiskTier(dir, maxBytes)
	if err != nil {
		t.Fatalf("boot over a torn index file must succeed, got: %v", err)
	}
	defer d2.Close()
	if got := d2.Len(); got != 0 {
		t.Fatalf("torn single-shard index must be dropped entirely, got Len=%d", got)
	}
}

// TestReshardRemovesStaleShardFiles: reopening at a smaller budget (fewer shards) must
// re-home every entry by hash into the new shards and delete the now-stale higher-numbered
// shard files, so a later boot neither loses nor double-counts entries.
func TestReshardRemovesStaleShardFiles(t *testing.T) {
	dir := t.TempDir()
	d1, err := NewDiskTier(dir, 64<<20) // 64 shards
	if err != nil {
		t.Fatal(err)
	}
	if len(d1.shards) < 2 {
		t.Fatalf("need a multi-shard tier first, got %d", len(d1.shards))
	}
	const N = 300
	body := strings.Repeat("z", 800) // 300*800 = 240 KiB, fits within the 1 MiB reopen too
	keys := make([]string, N)
	for i := 0; i < N; i++ {
		keys[i] = "seg-" + strconv.Itoa(i) + ".ts"
		putTier(t, d1, keys[i], body, "video/mp2t")
	}
	wantLen := d1.Len()
	if err := d1.Close(); err != nil {
		t.Fatal(err)
	}
	if got := len(shardIndexFiles(t, dir)); got < 2 {
		t.Fatalf("expected many per-shard files after 64-shard close, got %d", got)
	}

	// Reopen with a 1 MiB budget → a SINGLE shard. Every entry re-homes into shard 0; the
	// old index-1..N files become stale and must be removed.
	d2, err := NewDiskTier(dir, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	defer d2.Close()
	if len(d2.shards) != 1 {
		t.Fatalf("expected a single shard after shrink, got %d", len(d2.shards))
	}
	files := shardIndexFiles(t, dir)
	if len(files) != 1 || filepath.Base(files[0]) != "index-0.json" {
		t.Fatalf("stale shard files not removed after reshard: %v", files)
	}
	if got := d2.Len(); got != wantLen {
		t.Fatalf("after reshard Len = %d, want %d (re-home lost entries)", got, wantLen)
	}
	for _, k := range keys {
		if _, _, ok := getTier(t, d2, k); !ok {
			t.Fatalf("%s lost across reshard 64->1", k)
		}
	}
}
