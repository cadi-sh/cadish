package admin

import (
	"os"
	"path/filepath"
	"testing"
)

// TestCachedCheckReusesUntilFileChanges proves /api/config's check report is memoized
// while the Cadishfile is unchanged and recomputed once it changes on disk.
func TestCachedCheckReusesUntilFileChanges(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "Cadishfile")
	const v1 = "x.test {\n\tupstream a { to http://h:80 }\n\troute -> a\n}\n"
	if err := os.WriteFile(path, []byte(v1), 0o600); err != nil {
		t.Fatal(err)
	}
	s := &Server{cfgPath: path}

	r1, err := s.cachedCheck()
	if err != nil {
		t.Fatalf("first check: %v", err)
	}
	if r1 == nil {
		t.Fatal("first check returned nil report")
	}
	r2, err := s.cachedCheck()
	if err != nil {
		t.Fatalf("second check: %v", err)
	}
	// Unchanged file ⇒ identical cached report pointer (check.Check not re-run).
	if r2 != r1 {
		t.Fatal("unchanged file should serve the cached report pointer; got a recompute")
	}

	// Change the file (different length ⇒ different size ⇒ key invalidated even if
	// the mtime clock is coarse).
	const v2 = "y.example {\n\tupstream b { to http://h2:80 }\n\troute -> b\n\tcache { ram 8MiB }\n}\n"
	if err := os.WriteFile(path, []byte(v2), 0o600); err != nil {
		t.Fatal(err)
	}
	r3, err := s.cachedCheck()
	if err != nil {
		t.Fatalf("check after change: %v", err)
	}
	if r3 == r1 {
		t.Fatal("changed file must invalidate the cache and recompute the report")
	}
	// The recomputed report reflects the new content.
	if r3.Path == "" || len(r3.Sites) != 1 {
		t.Fatalf("recomputed report should describe the new 1-site config, got %d sites", len(r3.Sites))
	}
}

// TestCachedCheckDoesNotCacheWhenUnstattable proves a missing/unstattable path is not
// cached: each call recomputes (and keeps surfacing the error) rather than freezing a
// stale result.
func TestCachedCheckDoesNotCacheWhenUnstattable(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "does-not-exist")
	s := &Server{cfgPath: path}

	if _, err := s.cachedCheck(); err == nil {
		t.Fatal("expected an error checking a missing file")
	}
	s.cfgCheckMu.Lock()
	have := s.cfgCheckHave
	s.cfgCheckMu.Unlock()
	if have {
		t.Fatal("an unstattable path must not populate the cache")
	}
}
