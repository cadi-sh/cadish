package edgeir

import (
	"testing"

	"github.com/cadi-sh/cadish/internal/pipeline"
)

// TestServerOnlyEdgeKindsMatchPipelineTable asserts edgeir's server-only matcher set is a
// faithful copy of the authoritative pipeline matcher catalog's EdgeServerOnly rows
// (CAD-59). serverOnlyEdgeKinds is now DERIVED from pipeline.ServerOnlyMatcherKeywords, so
// this is a belt-and-suspenders lockstep: if the derivation is ever replaced by a hand-kept
// copy (or the table's edge classification changes), the two sets must still agree here.
// Combined with the conformance TestServerOnlyKindsInLockstep (edgeir ↔ the JS/coverage
// mirror), the edge-native vs delegate classification is single-sourced end-to-end.
func TestServerOnlyEdgeKindsMatchPipelineTable(t *testing.T) {
	want := pipeline.ServerOnlyMatcherKeywords()
	got := ServerOnlyEdgeKinds()
	for k := range want {
		if !got[k] {
			t.Errorf("pipeline marks matcher kind %q server-only but edgeir.serverOnlyEdgeKinds does not", k)
		}
	}
	for k := range got {
		if !want[k] {
			t.Errorf("edgeir.serverOnlyEdgeKinds lists %q but the pipeline table does not — stale entry", k)
		}
	}
	if len(want) != len(got) {
		t.Errorf("set sizes differ: pipeline=%d, edgeir=%d", len(want), len(got))
	}
}
