package gateway

import (
	"strings"
	"testing"

	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"
)

// TestZeroBackendRuleSurfacesReject: a rule with NO backendRefs (a redirect-only or empty
// rule) must not be silently skipped — it must surface an observable HTTPRoute reject
// explaining that the rule contributed no backend, so an operator can see why its matches
// fall through to the terminal 404.
func TestZeroBackendRuleSurfacesReject(t *testing.T) {
	rt := httpRoute("prod", "r", "g", "example.com", "web", 80, []match{{"/", gatewayv1.PathMatchPathPrefix}})
	// Strip the backendRefs to model a redirect-only / empty rule.
	rt.Spec.Rules[0].BackendRefs = nil

	in := Inputs{
		Classes:  []*gatewayv1.GatewayClass{gatewayClass("cadish", ControllerName)},
		Gateways: []*gatewayv1.Gateway{gw("prod", "g", "cadish", "")},
		Routes:   []*gatewayv1.HTTPRoute{rt},
	}
	r := TranslateResult(in)

	// The route still attached to the listener → Accepted.
	if !r.AcceptedRoutes["prod/r"] {
		t.Fatalf("a route with a zero-backend rule still attaches to the listener, so it is Accepted")
	}
	// No backend resolved → the route is NOT ResolvedRefs.
	if r.ResolvedRoutes["prod/r"] {
		t.Fatalf("a rule that contributes no backend must NOT mark the route ResolvedRefs")
	}
	found := false
	for _, rj := range r.Rejects {
		if rj.Kind == "HTTPRoute" && strings.Contains(rj.Reason, "contributed no backend") {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected a zero-backend reject explaining the rule contributed no backend, got: %+v", r.Rejects)
	}
}

// TestZeroBackendRuleDoesNotBlockSiblingRules: a zero-backend rule (rule 0) is Gateway-API
// valid and must NOT prevent a sibling rule (rule 1) with a real backend from serving. The
// zero-backend rule is only an observable status reason, not an error that fails the route.
func TestZeroBackendRuleDoesNotBlockSiblingRules(t *testing.T) {
	rt := httpRoute("prod", "r", "g", "example.com", "web", 80, []match{{"/redir", gatewayv1.PathMatchPathPrefix}})
	// Rule 0: redirect-only / empty (no backendRefs).
	rt.Spec.Rules[0].BackendRefs = nil
	// Rule 1: a real backend for /app.
	pp := gatewayv1.PathMatchPathPrefix
	rt.Spec.Rules = append(rt.Spec.Rules, gatewayv1.HTTPRouteRule{
		Matches: []gatewayv1.HTTPRouteMatch{{Path: &gatewayv1.HTTPPathMatch{Type: &pp, Value: ptr("/app")}}},
		BackendRefs: []gatewayv1.HTTPBackendRef{{
			BackendRef: gatewayv1.BackendRef{
				BackendObjectReference: gatewayv1.BackendObjectReference{
					Name: gatewayv1.ObjectName("web"),
					Port: ptr(int32(80)),
				},
			},
		}},
	})

	in := Inputs{
		Classes:  []*gatewayv1.GatewayClass{gatewayClass("cadish", ControllerName)},
		Gateways: []*gatewayv1.Gateway{gw("prod", "g", "cadish", "")},
		Routes:   []*gatewayv1.HTTPRoute{rt},
	}
	out, rejects := Translate(in)

	// The sibling rule's backend must still be programmed.
	if !strings.Contains(out, "/app") {
		t.Fatalf("the sibling rule with a real backend must still serve; rendered config:\n%s", out)
	}
	// And the zero-backend rule is still surfaced as a reject.
	foundZero := false
	for _, rj := range rejects {
		if rj.Kind == "HTTPRoute" && strings.Contains(rj.Reason, "contributed no backend") {
			foundZero = true
		}
	}
	if !foundZero {
		t.Fatalf("the zero-backend rule must still be surfaced as a reject; rejects=%+v", rejects)
	}
}
