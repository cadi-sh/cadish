package config

import (
	"crypto/sha256"
	"os"
	"sync"
	"sync/atomic"

	"github.com/cadi-sh/cadish/internal/cadishfile"
)

// A reload re-parses the WHOLE Cadishfile every time: Server.Reload (the SIGHUP
// path) re-reads the same file on every signal and drives it back through
// tokenize + parse, even when nothing in the file changed. The parse cache
// memoizes cadishfile.Parse keyed by the source content hash so a byte-identical
// reload skips the tokenize+parse front-end entirely and reuses the previously
// parsed AST.
//
// Scope — why whole-file only, and why it is sound:
//
//  1. The cached value is the RAW parse result (cadishfile.Parse) with env
//     substitution already applied. It is a pure function of (name, src): imports
//     are NOT spliced into it (SpliceImports runs later, per-site, in buildSite and
//     re-reads fragments from disk on every build) and geo databases are re-opened
//     by buildGeo on every build, so a changed fragment or geo file is NEVER masked
//     by a parse-cache hit.
//
//  2. The ONLY code that mutates the parsed AST is cadishfile.SubstituteEnv (it
//     rewrites Arg.Raw/Kind in place). Everything downstream — the global *FromFile
//     parsers, ExpandGroups (which reuses node pointers), SpliceImports (returns a
//     shallow copy), Compile, buildStore/buildOrigins/buildGeo — treats the AST as
//     READ-ONLY. So a cached, fully-substituted AST is immutable and safe to reuse
//     and to read concurrently.
//
//  3. ENV STALENESS TRAP. "{$VAR}" placeholders resolve against the process
//     environment at load time, so identical file bytes can compile to DIFFERENT
//     configs across reloads if the environment changed. A cached post-substitution
//     AST would freeze the FIRST reload's env values. We defeat this by construction:
//     a source that contains ANY "{$" env placeholder is NEVER cached (parseCacheKey
//     returns cacheable=false), so it re-parses and re-substitutes on every load and
//     a changed environment is always re-resolved. Only env-free sources — where
//     SubstituteEnv is a no-op and the AST is genuinely a pure function of the bytes
//     — are cached. This also means a cache HIT can skip SubstituteEnv entirely.
//
// Per-site caching (reuse compiled *Pipeline for unchanged sites) was considered and
// deliberately NOT done: buildSite is entangled with opening fresh cache stores and
// starting lb pools per reload (the store/pool transplant in ApplyConfig owns warm
// reuse already), so a per-site compile cache would be invasive for little gain over
// the whole-file skip on the SIGHUP path. Whole-file-only is the right scope for now.

// parseCacheCap bounds the number of retained ASTs. Reloads key on a small set of
// stable names (a config path, "<ingress>"), so a handful of entries covers every
// real caller; the cap is a backstop against an unbounded set of distinct sources.
const parseCacheCap = 16

var (
	parseCacheMu      sync.Mutex
	parseCacheEntries = map[string]*cadishfile.File{}
	parseCacheOrder   []string // FIFO of keys for cap eviction

	// parseCacheHits/Misses count cache outcomes for test instrumentation. A "miss"
	// is any load that ran cadishfile.Parse (whether or not the result was cacheable).
	parseCacheHits   atomic.Int64
	parseCacheMisses atomic.Int64
)

// parseCacheKey returns the cache key for (name, src) and whether the source is
// cacheable at all. A source carrying an env placeholder ("{$…}") is NOT cacheable
// (see the env-staleness note above); its key is unused.
func parseCacheKey(name, src string) (key string, cacheable bool) {
	if cadishfile.ContainsEnvPlaceholder(src) {
		return "", false
	}
	h := sha256.New()
	h.Write([]byte(name))
	h.Write([]byte{0}) // domain-separate name from src
	h.Write([]byte(src))
	return string(h.Sum(nil)), true
}

// lookupParsed returns the cached AST for key, or nil on a miss.
func lookupParsed(key string) *cadishfile.File {
	parseCacheMu.Lock()
	defer parseCacheMu.Unlock()
	return parseCacheEntries[key]
}

// storeParsed records file under key, evicting the oldest entry if at capacity.
func storeParsed(key string, file *cadishfile.File) {
	parseCacheMu.Lock()
	defer parseCacheMu.Unlock()
	if _, ok := parseCacheEntries[key]; ok {
		parseCacheEntries[key] = file
		return
	}
	if len(parseCacheOrder) >= parseCacheCap {
		oldest := parseCacheOrder[0]
		parseCacheOrder = parseCacheOrder[1:]
		delete(parseCacheEntries, oldest)
	}
	parseCacheEntries[key] = file
	parseCacheOrder = append(parseCacheOrder, key)
}

// parseCadishfile is the cached front end for cadishfile.Parse + SubstituteEnv. On a
// cache hit it returns the previously parsed, env-substituted AST WITHOUT re-parsing
// or re-substituting (sound only because cacheable sources are env-free — see above).
// On a miss it parses, substitutes env, and — when cacheable — stores the result.
func parseCadishfile(name, src string) (*cadishfile.File, error) {
	key, cacheable := parseCacheKey(name, src)
	if cacheable {
		if f := lookupParsed(key); f != nil {
			parseCacheHits.Add(1)
			return f, nil
		}
	}
	parseCacheMisses.Add(1)
	file, err := cadishfile.Parse(name, []byte(src))
	if err != nil {
		return nil, err
	}
	// Resolve {$ENV} placeholders against the process environment before caching.
	// For a cacheable (env-free) source this is a value-idempotent no-op; for a
	// non-cacheable source it does the real substitution and the result is not cached.
	cadishfile.SubstituteEnv(file, os.LookupEnv)
	if cacheable {
		storeParsed(key, file)
	}
	return file, nil
}
