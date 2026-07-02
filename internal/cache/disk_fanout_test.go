package cache

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"testing"
)

// flatBlobPath returns the OLD v1 flat blob path for a key (used to build a pre-migration
// on-disk state). The current derivation is blobPath (fan-out); this mirrors what an older
// build wrote.
func flatBlobPath(blobDir, key string) string {
	sum := sha256.Sum256([]byte(key))
	return filepath.Join(blobDir, hex.EncodeToString(sum[:]))
}

// writeTestIndex persists a v1-style index.json (a flat list of ObjectMeta) so load()
// reloads the referenced blobs — the same format load() reads.
func writeTestIndex(t *testing.T, dir string, metas []ObjectMeta) {
	t.Helper()
	b, err := json.Marshal(persisted{Entries: metas})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "index.json"), b, 0o600); err != nil {
		t.Fatal(err)
	}
}

// TestBlobPathFanout pins the derived layout: <blobDir>/<aa>/<bb>/<hash>, aa/bb = first
// two hex bytes of sha256(key).
func TestBlobPathFanout(t *testing.T) {
	d := &DiskTier{blobDir: "/cache/blobs"}
	key := "host\x1f/some/object"
	sum := sha256.Sum256([]byte(key))
	name := hex.EncodeToString(sum[:])
	want := filepath.Join("/cache/blobs", name[0:2], name[2:4], name)
	if got := d.blobPath(key); got != want {
		t.Fatalf("blobPath = %q, want %q", got, want)
	}
}

// TestFanoutWriteCommitGetRoundtrip: a fresh tier writes through wip/, commits into the
// fan-out tree, and Get serves the body — proving the new layout works end to end and the
// blob physically lands at the derived fan-out path.
func TestFanoutWriteCommitGetRoundtrip(t *testing.T) {
	dir := t.TempDir()
	d, err := NewDiskTier(dir, 64<<20)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()

	key := "host\x1f/media/seg-1.ts"
	body := []byte("segment-bytes-0123456789")
	putTier(t, d, key, string(body), "video/mp2t")

	// Physical location is the fan-out path, and nothing sits flat at the top level.
	if _, err := os.Stat(d.blobPath(key)); err != nil {
		t.Fatalf("blob not at fan-out path: %v", err)
	}
	if _, err := os.Stat(flatBlobPath(d.blobDir, key)); !os.IsNotExist(err) {
		t.Fatalf("blob unexpectedly present at flat path (err=%v)", err)
	}

	r, ok := d.Get(key)
	if !ok {
		t.Fatal("Get miss after commit")
	}
	defer r.Close()
	got, _ := io.ReadAll(r)
	if string(got) != string(body) {
		t.Fatalf("Get body = %q, want %q", got, body)
	}

	// The layout marker was written so a later boot skips the scan.
	if b, err := os.ReadFile(filepath.Join(dir, "blobs", ".layout")); err != nil || string(b) == "" {
		t.Fatalf("layout marker not written: err=%v", err)
	}
}

// TestMigrateFlatToFanout builds a v1 flat directory (no marker) with N committed blobs
// plus a crashed wip- orphan and a foreign junk file, boots the tier, and asserts:
// every blob is relocated to its fan-out home and served by Get; the wip orphan is
// reaped; the junk file is left untouched; the layout marker is written.
func TestMigrateFlatToFanout(t *testing.T) {
	dir := t.TempDir()
	blobDir := filepath.Join(dir, "blobs")
	if err := os.MkdirAll(blobDir, 0o700); err != nil {
		t.Fatal(err)
	}

	// N flat blobs, keyed so we can reload+Get them after migration. We must persist an
	// index too, since load() only reloads blobs referenced by index.json.
	const N = 50
	keys := make([]string, N)
	var metas []ObjectMeta
	for i := 0; i < N; i++ {
		key := fmt.Sprintf("host\x1f/obj/%d", i)
		keys[i] = key
		body := fmt.Sprintf("body-of-object-%d", i)
		if err := os.WriteFile(flatBlobPath(blobDir, key), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		metas = append(metas, ObjectMeta{Key: key, Size: int64(len(body))})
	}
	// Persist a v1-style flat index (a plain list of ObjectMeta — the format load reads).
	writeTestIndex(t, dir, metas)

	// A crashed pre-v2 wip orphan sitting flat, and a foreign junk file.
	orphan := filepath.Join(blobDir, "wip-crashed123")
	if err := os.WriteFile(orphan, []byte("half-written"), 0o600); err != nil {
		t.Fatal(err)
	}
	junk := filepath.Join(blobDir, "README-do-not-touch")
	if err := os.WriteFile(junk, []byte("operator note"), 0o600); err != nil {
		t.Fatal(err)
	}

	d, err := NewDiskTier(dir, 256<<20)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()

	// Every blob migrated to its fan-out home, none left flat, all served by Get.
	for i, key := range keys {
		if _, err := os.Stat(d.blobPath(key)); err != nil {
			t.Fatalf("blob %d not at fan-out path after migration: %v", i, err)
		}
		if _, err := os.Stat(flatBlobPath(blobDir, key)); !os.IsNotExist(err) {
			t.Fatalf("blob %d still at flat path after migration (err=%v)", i, err)
		}
		r, ok := d.Get(key)
		if !ok {
			t.Fatalf("Get miss for migrated blob %d", i)
		}
		want := fmt.Sprintf("body-of-object-%d", i)
		got, _ := io.ReadAll(r)
		r.Close()
		if string(got) != want {
			t.Fatalf("migrated blob %d body = %q, want %q", i, got, want)
		}
	}

	// wip orphan reaped.
	if _, err := os.Stat(orphan); !os.IsNotExist(err) {
		t.Fatalf("wip- orphan survived migration (err=%v)", err)
	}
	// Foreign junk untouched.
	if b, err := os.ReadFile(junk); err != nil || string(b) != "operator note" {
		t.Fatalf("junk file disturbed by migration: err=%v content=%q", err, b)
	}
	// Marker written.
	if b, err := os.ReadFile(filepath.Join(blobDir, ".layout")); err != nil || len(b) == 0 {
		t.Fatalf("layout marker not written after migration: err=%v", err)
	}
}

// TestMigrateFlatToFanoutManyBlobsMultiPass exercises the scan-until-clean, mutate-between-
// passes structure (CAD L1) with MORE flat blobs than fit in a single pass worklist: with
// migratePassCap lowered below N, migration must run several passes (open fresh, collect a
// bounded batch, close, move, re-scan) and still relocate every blob exactly once with no
// silent loss. This is the regression guard for the getdents-cursor hazard — a single
// stream-and-mutate loop would drop entries here.
func TestMigrateFlatToFanoutManyBlobsMultiPass(t *testing.T) {
	// Force multiple passes over a modest fixture: cap well below N so several open/close
	// cycles are required. Restore the production default afterward.
	const N = 10000
	oldCap := migratePassCap
	migratePassCap = 1000
	defer func() { migratePassCap = oldCap }()

	dir := t.TempDir()
	blobDir := filepath.Join(dir, "blobs")
	if err := os.MkdirAll(blobDir, 0o700); err != nil {
		t.Fatal(err)
	}
	keys := make([]string, N)
	var metas []ObjectMeta
	for i := 0; i < N; i++ {
		key := fmt.Sprintf("host\x1f/many/%d", i)
		keys[i] = key
		body := fmt.Sprintf("b%d", i)
		if err := os.WriteFile(flatBlobPath(blobDir, key), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		metas = append(metas, ObjectMeta{Key: key, Size: int64(len(body))})
	}
	writeTestIndex(t, dir, metas)

	d, err := NewDiskTier(dir, 512<<20)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()

	// Every one of the N blobs relocated to its fan-out home; none left flat. Sampling
	// Get across the set proves the multi-pass migration lost nothing.
	for i, key := range keys {
		if _, err := os.Stat(d.blobPath(key)); err != nil {
			t.Fatalf("blob %d not at fan-out path after multi-pass migration: %v", i, err)
		}
		if _, err := os.Stat(flatBlobPath(blobDir, key)); !os.IsNotExist(err) {
			t.Fatalf("blob %d still flat after multi-pass migration (err=%v)", i, err)
		}
	}
	for _, i := range []int{0, 1, N / 2, N - 2, N - 1} {
		r, ok := d.Get(keys[i])
		if !ok {
			t.Fatalf("Get miss for migrated blob %d (multi-pass)", i)
		}
		got, _ := io.ReadAll(r)
		r.Close()
		if want := fmt.Sprintf("b%d", i); string(got) != want {
			t.Fatalf("migrated blob %d body = %q, want %q", i, got, want)
		}
	}
	// No flat blobs remain at the top level (all fan-out subdirs + wip + marker only).
	ents, err := os.ReadDir(blobDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ents {
		if !e.IsDir() && isBlobName(e.Name()) {
			t.Fatalf("a flat blob %q survived the multi-pass migration", e.Name())
		}
	}
}

// TestMigrationIdempotentReboot: after a successful migration, a second boot honors the
// marker and does NOT re-scan/re-migrate. We prove the marker short-circuits by dropping a
// fresh flat blob (with no index entry) into the dir AFTER the first boot wrote the marker,
// then rebooting: because the marker is present the migration is skipped, so the planted
// flat blob is left exactly where it is (not relocated).
func TestMigrationIdempotentReboot(t *testing.T) {
	dir := t.TempDir()
	d, err := NewDiskTier(dir, 64<<20)
	if err != nil {
		t.Fatal(err)
	}
	putTier(t, d, "host\x1f/a", "aaa", "text/plain")
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	blobDir := filepath.Join(dir, "blobs")
	if _, err := os.Stat(filepath.Join(blobDir, ".layout")); err != nil {
		t.Fatalf("precondition: marker should exist after first boot: %v", err)
	}

	// Plant a flat blob the migration WOULD relocate if it ran.
	planted := flatBlobPath(blobDir, "host\x1f/planted")
	if err := os.WriteFile(planted, []byte("planted"), 0o600); err != nil {
		t.Fatal(err)
	}

	d2, err := NewDiskTier(dir, 64<<20)
	if err != nil {
		t.Fatal(err)
	}
	defer d2.Close()

	// Marker honored: no migration ran, so the planted flat blob stays flat.
	if _, err := os.Stat(planted); err != nil {
		t.Fatalf("marker not honored — planted flat blob was relocated (migration re-ran): %v", err)
	}
	if _, err := os.Stat(d2.blobPath("host\x1f/planted")); !os.IsNotExist(err) {
		t.Fatalf("marker not honored — planted blob appeared at fan-out path (err=%v)", err)
	}
	// The originally-committed object still serves across the reboot.
	if _, ok := d2.Get("host\x1f/a"); !ok {
		t.Fatal("committed object lost across idempotent reboot")
	}
}

// TestMigrationHandlesAlreadyMigratedDuplicate: a partial prior migration may have left a
// blob at BOTH its flat and fan-out paths. Re-migrating must keep the fan-out copy and drop
// the flat duplicate (same hash = same content), never error.
func TestMigrationHandlesAlreadyMigratedDuplicate(t *testing.T) {
	dir := t.TempDir()
	blobDir := filepath.Join(dir, "blobs")
	if err := os.MkdirAll(blobDir, 0o700); err != nil {
		t.Fatal(err)
	}
	key := "host\x1f/dup"
	body := []byte("dup-body")
	// Write the SAME content at both locations (simulate a crash after rename but... — or a
	// re-run over an already-moved blob still lingering flat).
	flat := flatBlobPath(blobDir, key)
	d0 := &DiskTier{blobDir: blobDir}
	fan := d0.blobPath(key)
	if err := os.MkdirAll(filepath.Dir(fan), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(flat, body, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(fan, body, 0o600); err != nil {
		t.Fatal(err)
	}
	writeTestIndex(t, dir, []ObjectMeta{{Key: key, Size: int64(len(body))}})

	d, err := NewDiskTier(dir, 64<<20)
	if err != nil {
		t.Fatalf("boot over partial-migration state failed: %v", err)
	}
	defer d.Close()

	if _, err := os.Stat(flat); !os.IsNotExist(err) {
		t.Fatalf("flat duplicate not dropped (err=%v)", err)
	}
	r, ok := d.Get(key)
	if !ok {
		t.Fatal("Get miss after dedup migration")
	}
	got, _ := io.ReadAll(r)
	r.Close()
	if string(got) != string(body) {
		t.Fatalf("body = %q, want %q", got, body)
	}
}
