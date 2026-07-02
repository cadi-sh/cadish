package config

import (
	"testing"

	"github.com/cadi-sh/cadish/internal/cadishfile"
)

// resetParseCacheForTest clears the process-global parse cache and its counters so a
// test starts from a known state (other tests in the package also load configs).
func resetParseCacheForTest() {
	parseCacheMu.Lock()
	parseCacheEntries = map[string]*cadishfile.File{}
	parseCacheOrder = nil
	parseCacheMu.Unlock()
	parseCacheHits.Store(0)
	parseCacheMisses.Store(0)
}

// TestParseCacheHitOnIdenticalBytes proves a byte-identical re-parse (the SIGHUP
// reload path) is served from cache without re-running cadishfile.Parse, and that any
// byte change misses.
func TestParseCacheHitOnIdenticalBytes(t *testing.T) {
	resetParseCacheForTest()
	const src = "x.test {\n\tupstream a { to http://h:80 }\n\troute -> a\n}\n"

	f1, err := parseCadishfile("cad57-hit", src)
	if err != nil {
		t.Fatal(err)
	}
	if got := parseCacheMisses.Load(); got != 1 {
		t.Fatalf("first parse: want 1 miss, got %d", got)
	}
	if got := parseCacheHits.Load(); got != 0 {
		t.Fatalf("first parse: want 0 hits, got %d", got)
	}

	f2, err := parseCadishfile("cad57-hit", src)
	if err != nil {
		t.Fatal(err)
	}
	if got := parseCacheHits.Load(); got != 1 {
		t.Fatalf("second parse (identical): want 1 hit, got %d", got)
	}
	if got := parseCacheMisses.Load(); got != 1 {
		t.Fatalf("second parse (identical): want still 1 miss, got %d", got)
	}
	// A cache hit reuses the exact same AST pointer — no re-parse allocation.
	if f1 != f2 {
		t.Fatalf("cache hit returned a different *File; expected the cached pointer reused")
	}

	// Any byte change is a fresh parse (a miss), not a stale hit.
	_, err = parseCadishfile("cad57-hit", src+"\n")
	if err != nil {
		t.Fatal(err)
	}
	if got := parseCacheMisses.Load(); got != 2 {
		t.Fatalf("changed bytes: want 2 misses, got %d", got)
	}
	if got := parseCacheHits.Load(); got != 1 {
		t.Fatalf("changed bytes: want still 1 hit, got %d", got)
	}
}

// TestParseCacheNameSeparated proves the cache key includes the diagnostic name, so a
// disk config and generated text that share bytes never collide.
func TestParseCacheNameSeparated(t *testing.T) {
	resetParseCacheForTest()
	const src = "x.test {\n\tupstream a { to http://h:80 }\n\troute -> a\n}\n"
	if _, err := parseCadishfile("name-A", src); err != nil {
		t.Fatal(err)
	}
	if _, err := parseCadishfile("name-B", src); err != nil {
		t.Fatal(err)
	}
	if got := parseCacheMisses.Load(); got != 2 {
		t.Fatalf("different names, same bytes: want 2 misses, got %d", got)
	}
	if got := parseCacheHits.Load(); got != 0 {
		t.Fatalf("different names, same bytes: want 0 hits, got %d", got)
	}
}

// TestParseCacheEnvNotStale is the staleness-trap guard: a source with a "{$VAR}"
// placeholder must NEVER be cached, so identical file bytes re-resolve against the
// CURRENT environment on every load (a changed env value is not frozen by the cache).
func TestParseCacheEnvNotStale(t *testing.T) {
	resetParseCacheForTest()
	// A semantics-free body directive carrying an env placeholder — parseCadishfile
	// substitutes it; we read the resulting AST arg directly (no Config semantics
	// needed to prove the env value tracks the environment, not the cache).
	const src = "x.test {\n\theader_up X-Env {$CAD57_ENV}\n}\n"

	argValue := func(f *cadishfile.File) string {
		t.Helper()
		d, ok := f.Sites[0].Body[0].(*cadishfile.Directive)
		if !ok {
			t.Fatalf("expected a Directive node, got %T", f.Sites[0].Body[0])
		}
		return d.Args[len(d.Args)-1].Raw
	}

	t.Setenv("CAD57_ENV", "one")
	f1, err := parseCadishfile("cad57-env", src)
	if err != nil {
		t.Fatal(err)
	}
	if v := argValue(f1); v != "one" {
		t.Fatalf("first load: want env value \"one\", got %q", v)
	}

	t.Setenv("CAD57_ENV", "two")
	f2, err := parseCadishfile("cad57-env", src)
	if err != nil {
		t.Fatal(err)
	}
	if v := argValue(f2); v != "two" {
		t.Fatalf("second load after env change: want \"two\" (not stale), got %q", v)
	}

	// Neither load should have been cached (both are genuine parses of an env source).
	if got := parseCacheHits.Load(); got != 0 {
		t.Fatalf("env-placeholder source must never be served from cache; got %d hits", got)
	}
	if got := parseCacheMisses.Load(); got != 2 {
		t.Fatalf("env-placeholder source: want 2 misses, got %d", got)
	}
	// And the key helper reports it as non-cacheable.
	if _, cacheable := parseCacheKey("cad57-env", src); cacheable {
		t.Fatal("parseCacheKey should report an env-placeholder source as non-cacheable")
	}
}

// TestParseCacheReloadReuse proves the win end-to-end through the real LoadString
// seam: a byte-identical reload reuses the cached parse, and the resulting config is
// equivalent (same site set).
func TestParseCacheReloadReuse(t *testing.T) {
	resetParseCacheForTest()
	const src = "x.test {\n\tupstream a { to http://h:80 }\n\troute -> a\n}\n"

	c1, err := LoadString("cad57-reload", src)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c1.Close() })
	c2, err := LoadString("cad57-reload", src)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c2.Close() })

	if got := parseCacheHits.Load(); got != 1 {
		t.Fatalf("identical reload via LoadString: want 1 parse-cache hit, got %d", got)
	}
	if len(c1.Sites) != len(c2.Sites) || len(c1.Sites) != 1 {
		t.Fatalf("both loads must build the same 1-site config, got %d and %d", len(c1.Sites), len(c2.Sites))
	}
	// The two builds own DISTINCT cache stores (buildSite opens fresh stores every
	// load); the cache reuses only the immutable AST, never the store.
	if c1.Sites[0].Store == c2.Sites[0].Store {
		t.Fatal("expected distinct per-load cache stores; the parse cache must not share built stores")
	}
}

// TestParseCacheEviction proves the cap-bounded FIFO eviction keeps the map from
// growing without bound.
func TestParseCacheEviction(t *testing.T) {
	resetParseCacheForTest()
	// Fill past the cap with distinct sources.
	for i := 0; i < parseCacheCap+5; i++ {
		src := "x.test {\n\theader_up X-N " + string(rune('a'+i)) + "\n}\n"
		if _, err := parseCadishfile("cad57-evict", src); err != nil {
			t.Fatal(err)
		}
	}
	parseCacheMu.Lock()
	n := len(parseCacheEntries)
	order := len(parseCacheOrder)
	parseCacheMu.Unlock()
	if n > parseCacheCap {
		t.Fatalf("cache exceeded cap: %d entries > %d", n, parseCacheCap)
	}
	if order != n {
		t.Fatalf("order/entries out of sync: %d order vs %d entries", order, n)
	}
}
