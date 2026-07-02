package ingress

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// Artifact-level guards for the two staging deploy bugs (audit 2026-06-24). The
// envtest e2e constructs the controller programmatically with a cluster-admin client,
// so it cannot catch a manifest flag-form bug or a missing RBAC verb. These pure-text
// assertions over the shipped manifests can — and belong in the green gate.

func readDeploy(t *testing.T, rel string) string {
	t.Helper()
	// Tests run with CWD = package dir (internal/ingress); deploy/ is two levels up.
	b, err := os.ReadFile(filepath.Join("..", "..", "deploy", rel))
	if err != nil {
		t.Fatalf("read %s: %v", rel, err)
	}
	return string(b)
}

// TestLeaderElectFlagFormInManifests: `-leader-elect` must be passed as a SINGLE
// `-leader-elect=<bool>` token. The two-token form (`-leader-elect` then `"true"`)
// makes Go's flag.Parse stop at the positional and silently drop every later flag —
// the staging bug that sent the lease to the wrong namespace. Flag any known bool flag
// followed by a separate value token.
func TestLeaderElectFlagFormInManifests(t *testing.T) {
	files := []string{"k8s/ingress-controller.yaml"}
	// Bare bool flags that must never be followed by a separate value list item.
	boolFlag := regexp.MustCompile(`(?m)^\s*-\s*-leader-elect\s*$`)
	for _, f := range files {
		src := readDeploy(t, f)
		if boolFlag.MatchString(src) {
			t.Errorf("%s: `-leader-elect` appears as a bare arg (two-token form) — use `-leader-elect=<bool>` so flag.Parse does not drop later flags", f)
		}
		if !strings.Contains(src, "-leader-elect=") {
			t.Errorf("%s: expected a `-leader-elect=<bool>` token", f)
		}
	}
}

// TestControllerProbesUseWarmReadyz pins the warm-readiness wiring in the shipped manifests
// and the Helm chart: the controller's startupProbe + readinessProbe MUST be an httpGet on
// /.cadish/readyz (so k8s does not route to an un-warmed pod), while the livenessProbe MUST
// stay a tcpSocket probe (process-alive, not warm — a warm-based liveness would kill a pod
// that is merely between configs). Asserted over the raw manifests AND the Helm template so
// the two never drift.
func TestControllerProbesUseWarmReadyz(t *testing.T) {
	files := []string{
		"k8s/ingress-controller.yaml",
		"k8s/gateway-controller.yaml",
		"helm/cadish/templates/controller.yaml",
	}
	// startupProbe / readinessProbe must each carry an httpGet of /.cadish/readyz.
	startup := regexp.MustCompile(`(?s)startupProbe:\s*\n\s*httpGet:\s*\n\s*path:\s*/\.cadish/readyz`)
	readiness := regexp.MustCompile(`(?s)readinessProbe:\s*\n\s*httpGet:\s*\n\s*path:\s*/\.cadish/readyz`)
	// livenessProbe must remain a tcpSocket probe (NOT httpGet).
	livenessTCP := regexp.MustCompile(`(?s)livenessProbe:\s*\n\s*tcpSocket:`)
	for _, f := range files {
		src := readDeploy(t, f)
		if !startup.MatchString(src) {
			t.Errorf("%s: startupProbe must be httpGet /.cadish/readyz", f)
		}
		if !readiness.MatchString(src) {
			t.Errorf("%s: readinessProbe must be httpGet /.cadish/readyz", f)
		}
		if !livenessTCP.MatchString(src) {
			t.Errorf("%s: livenessProbe must stay tcpSocket (process-alive, not warm)", f)
		}
		// Defensive: the liveness probe must NOT have been switched to the readyz endpoint.
		liveBlock := regexp.MustCompile(`(?s)livenessProbe:.*?(failureThreshold|resources:)`).FindString(src)
		if strings.Contains(liveBlock, "/.cadish/readyz") {
			t.Errorf("%s: livenessProbe must NOT use the warm-readiness endpoint", f)
		}
	}
}

// TestControllerRBACGrantsServices: the status writer reads the publish Service to
// resolve the advertised address; without `services` get the GET is RBAC-forbidden and
// status.loadBalancer never populates (the second staging bug). The controller
// ClusterRole MUST grant services get.
func TestControllerRBACGrantsServices(t *testing.T) {
	src := readDeploy(t, "k8s/rbac-controller.yaml")
	// crude but sufficient: the controller ClusterRole must mention a services resource
	// with a get verb. Assert both tokens are present (the file is small + single-role).
	if !strings.Contains(src, "services") {
		t.Error("rbac-controller.yaml: controller ClusterRole does not grant `services` (status writer cannot read the publish Service)")
	}
	if !regexp.MustCompile(`(?s)services.*?get|get.*?services`).MatchString(src) {
		t.Error("rbac-controller.yaml: `services` is present but without a `get` verb")
	}
}

// TestControllerRBACServicesVerbs pins the `services` rule to exactly get/list/watch
// across EVERY shipped RBAC surface that runs the Layer-1 resolver — the two controller
// manifests, the standalone resolver ClusterRole, the Gateway controller, and the Helm
// chart's ClusterRole. Each needs:
//   - `get` — the status writer's direct GET of the single publish Service
//     (resolvePublishAddress);
//   - `list`/`watch` — the Layer-1 resolver's Service informer (CAD-11): EndpointSlices
//     key ports by NAME, so a multi-port Service referenced by port NUMBER is
//     disambiguated from the Service spec; without list/watch the informer cache never
//     syncs and the binary FAILS AT STARTUP (WaitForCacheSync names services). An old
//     ClusterRole under a new binary is an upgrade-ordering break — this guard keeps
//     every shipped manifest carrying the full verb set.
//
// The Helm template is asserted with the same text regex the other files use: its
// `services` rule lines are plain YAML (no templating inside the rule), so the match is
// exact; if templating is ever introduced there, switch that file to line checks.
//
// Any WRITE verb on services would be over-privilege and must never appear, in any file.
func TestControllerRBACServicesVerbs(t *testing.T) {
	// Match the services rule's verbs list: `resources: ["services"]` then `verbs: [...]`.
	rule := regexp.MustCompile(`(?s)resources:\s*\[\s*"services"\s*\]\s*\n\s*verbs:\s*\[([^\]]*)\]`)
	files := []string{
		"k8s/rbac-controller.yaml",
		"k8s/rbac-controller-scoped.yaml",
		"k8s/rbac-resolver.yaml",
		"k8s/rbac-gateway.yaml",
		"helm/cadish/templates/controller.yaml",
	}
	for _, f := range files {
		src := readDeploy(t, f)
		matches := rule.FindAllStringSubmatch(src, -1)
		if len(matches) == 0 {
			t.Fatalf("%s: could not find the `services` rule verbs", f)
		}
		// Every services rule in the file must carry the read triple and no writes
		// (each file currently has exactly one; -1 keeps a future second rule honest).
		for _, m := range matches {
			verbs := m[1]
			for _, need := range []string{"get", "list", "watch"} {
				if !strings.Contains(verbs, need) {
					t.Errorf("%s: services rule must grant %q (publish-Service GET + the CAD-11 Service informer; an old ClusterRole hard-fails the new binary at startup); got verbs [%s]", f, need, verbs)
				}
			}
			for _, over := range []string{"create", "update", "patch", "delete"} {
				if strings.Contains(verbs, over) {
					t.Errorf("%s: services rule grants WRITE verb %q (cadish only reads Services); got verbs [%s]", f, over, verbs)
				}
			}
		}
	}
}

// TestScopedRBACManifestOmitsClusterWideSecretReads: the C1 scoped alternative
// (rbac-controller-scoped.yaml) must NOT grant cluster-wide secrets/configmaps in its
// ClusterRole (that is the whole point — those reads move to per-namespace Roles). It must
// still carry the per-namespace read Role (`cadish-ingress-reads`).
func TestScopedRBACManifestOmitsClusterWideSecretReads(t *testing.T) {
	src := readDeploy(t, "k8s/rbac-controller-scoped.yaml")
	// Isolate the ClusterRole document (between `kind: ClusterRole` and the next `---`).
	clusterRole := regexp.MustCompile(`(?s)kind: ClusterRole\b.*?\n---`).FindString(src)
	if clusterRole == "" {
		t.Fatal("rbac-controller-scoped.yaml: no ClusterRole document found")
	}
	// Strip comment lines so a NOTE mentioning "secrets"/"configmaps" is not a false hit;
	// the assertion targets the actual `resources:` rule.
	var ruleLines []string
	for _, ln := range strings.Split(clusterRole, "\n") {
		if !strings.HasPrefix(strings.TrimSpace(ln), "#") {
			ruleLines = append(ruleLines, ln)
		}
	}
	rules := strings.Join(ruleLines, "\n")
	if regexp.MustCompile(`resources:.*\b(secrets|configmaps)\b`).MatchString(rules) {
		t.Error("rbac-controller-scoped.yaml: ClusterRole must NOT grant cluster-wide secrets/configmaps (that defeats the scoped variant)")
	}
	if !strings.Contains(src, "cadish-ingress-reads") {
		t.Error("rbac-controller-scoped.yaml: missing the per-namespace `cadish-ingress-reads` read Role")
	}
	// The per-namespace read Role must still grant secrets+configmaps reads somewhere.
	if !regexp.MustCompile(`(?s)cadish-ingress-reads.*?secrets.*?configmaps|secrets.*?configmaps.*?cadish-ingress-reads`).MatchString(src) {
		t.Error("rbac-controller-scoped.yaml: per-namespace read Role does not grant secrets+configmaps")
	}
}
