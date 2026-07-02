package check

import "github.com/cadi-sh/cadish/internal/cadishfile"

// detectUnconsumedGlobalDirectives warns on every TOP-LEVEL directive in the leading
// global-options block ("{ … }" at the top of the file) that no consumer reads — dead
// config that parses and checks clean but never takes effect at runtime (the CAD-62
// trap: a global `trust_proxy` that silently did nothing behind Cloudflare). It reuses
// cadishfile.UnconsumedGlobalDirectives — the SAME detector `cadish run` calls at config
// load — so check and run never disagree (check≡run). The diagnostic is a WARNING; under
// -strict it becomes an error via Report.ExitCode, like every other check warning. A
// misplaced site-level directive (trust_proxy, cache_ttl, …) carries the specific "move
// it into each site block" hint; an unrecognized keyword gets the generic wording.
func detectUnconsumedGlobalDirectives(f *cadishfile.File, rep *Report) {
	for _, iss := range cadishfile.UnconsumedGlobalDirectives(f) {
		rep.Diagnostics = append(rep.Diagnostics, newDiag(SevWarning, iss.Pos, "unconsumed-global-directive", "%s", iss.Message()))
	}
}
