package cache

import (
	"os"
	"path/filepath"
	"testing"
)

// TestDiskCachePerms verifies the local-hardening fixes (security review #10/#11):
// the blob directory is 0700 (no cache-presence oracle) and every per-shard index file is
// 0600 (no leak of cached URLs/paths).
func TestDiskCachePerms(t *testing.T) {
	dir := t.TempDir()
	d, err := NewDiskTier(dir, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	putTier(t, d, "private/token-abc.m3u8", "data", "application/vnd.apple.mpegurl")
	if err := d.Close(); err != nil { // final synchronous index flush
		t.Fatal(err)
	}

	blobDir := filepath.Join(dir, "blobs")
	fi, err := os.Stat(blobDir)
	if err != nil {
		t.Fatal(err)
	}
	if perm := fi.Mode().Perm(); perm != 0o700 {
		t.Errorf("blob dir perm = %o, want 0700", perm)
	}

	// v3 persists one file per shard (index-<n>.json). At least one must exist and every
	// one must be 0600. (A 1 MiB budget collapses to a single shard, so there is exactly
	// one file, but iterate for robustness.)
	files, err := filepath.Glob(filepath.Join(dir, "index-*.json"))
	if err != nil {
		t.Fatal(err)
	}
	if len(files) == 0 {
		t.Fatalf("no per-shard index file written under %s", dir)
	}
	for _, idx := range files {
		fi2, err := os.Stat(idx)
		if err != nil {
			t.Fatalf("stat %s: %v", idx, err)
		}
		if perm := fi2.Mode().Perm(); perm != 0o600 {
			t.Errorf("%s perm = %o, want 0600", filepath.Base(idx), perm)
		}
	}
}
