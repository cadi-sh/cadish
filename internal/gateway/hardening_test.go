package gateway

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cadi-sh/cadish/internal/config"
	"github.com/cadi-sh/cadish/internal/ingress"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	k8sfake "k8s.io/client-go/kubernetes/fake"
	clienttesting "k8s.io/client-go/testing"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"
	gwfake "sigs.k8s.io/gateway-api/pkg/client/clientset/versioned/fake"
)

// TestStatusUpdateRetriesOnConflict (item 1): a resourceVersion conflict on the FIRST
// UpdateStatus must be retried (re-fetch the live object + re-apply) rather than logged and
// dropped. Without RetryOnConflict the GatewayClass would keep NO Accepted condition until
// the next spec change (informers resync at 0 → nothing re-triggers a reconcile).
func TestStatusUpdateRetriesOnConflict(t *testing.T) {
	gc := gatewayClass("cadish", ControllerName)
	gwcs := gwfake.NewSimpleClientset()
	mustCreate(t, gwcs, gc)

	var attempts int32
	gwcs.PrependReactor("update", "gatewayclasses", func(action clienttesting.Action) (bool, runtime.Object, error) {
		if action.GetSubresource() != "status" {
			return false, nil, nil
		}
		if atomic.AddInt32(&attempts, 1) == 1 {
			// First status write conflicts; RetryOnConflict must re-fetch + retry.
			return true, nil, apierrors.NewConflict(
				schema.GroupResource{Group: "gateway.networking.k8s.io", Resource: "gatewayclasses"},
				gc.Name, errors.New("stale resourceVersion"))
		}
		return false, nil, nil // let the default reactor apply the update
	})

	c := &Controller{gwcs: gwcs, log: slog.Default()}
	c.isLeader.Store(true)

	c.writeClassStatus(context.Background(), Inputs{Classes: []*gatewayv1.GatewayClass{gc}})

	if got := atomic.LoadInt32(&attempts); got < 2 {
		t.Fatalf("expected the status write to be RETRIED after a conflict, saw %d update attempt(s)", got)
	}
	live, err := gwcs.GatewayV1().GatewayClasses().Get(context.Background(), gc.Name, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if !condTrue(live.Status.Conditions, string(gatewayv1.GatewayClassConditionStatusAccepted)) {
		t.Fatal("Accepted=True was never written despite the retry (conflict was fatal, not retried)")
	}
}

// TestServiceUpdateNeedsReconcile (item 2): the gateway Service informer must poke a
// reconcile only when spec.Ports changes; annotation/label/status churn must be filtered
// out (mirrors the Layer-1 resolver's Service filter).
func TestServiceUpdateNeedsReconcile(t *testing.T) {
	base := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Name: "web", Namespace: "prod"},
		Spec:       corev1.ServiceSpec{Ports: []corev1.ServicePort{{Name: "http", Port: 80}}},
	}
	// Annotation-only churn: no re-reconcile.
	annOnly := base.DeepCopy()
	annOnly.Annotations = map[string]string{"foo": "bar"}
	if serviceUpdateNeedsReconcile(base, annOnly) {
		t.Fatal("an annotation-only Service update must NOT poke a reconcile")
	}
	// Status/LB-address churn: no re-reconcile.
	statusOnly := base.DeepCopy()
	statusOnly.Status.LoadBalancer.Ingress = []corev1.LoadBalancerIngress{{IP: "1.2.3.4"}}
	if serviceUpdateNeedsReconcile(base, statusOnly) {
		t.Fatal("a status-only Service update must NOT poke a reconcile")
	}
	// spec.Ports change: MUST re-reconcile (numeric port→name resolution can change).
	portChanged := base.DeepCopy()
	portChanged.Spec.Ports = []corev1.ServicePort{{Name: "http", Port: 8080}}
	if !serviceUpdateNeedsReconcile(base, portChanged) {
		t.Fatal("a spec.Ports change MUST poke a reconcile")
	}
	// Defensive: a non-Service object reconciles rather than being swallowed.
	if !serviceUpdateNeedsReconcile("not-a-service", base) {
		t.Fatal("a non-Service update should default to reconciling")
	}
}

// TestNextResyncBackoff (item 3): the periodic safety-net interval is the base while
// healthy and doubles per consecutive failure up to the cap.
func TestNextResyncBackoff(t *testing.T) {
	c := &Controller{resyncBase: 30 * time.Second, resyncMax: 5 * time.Minute}
	cases := []struct {
		failures int
		want     time.Duration
	}{
		{0, 30 * time.Second},
		{1, 60 * time.Second},
		{2, 120 * time.Second},
		{3, 240 * time.Second},
		{4, 5 * time.Minute}, // 480s clamps to the 5m cap
		{9, 5 * time.Minute}, // stays capped (no overflow)
	}
	for _, tc := range cases {
		c.reconcileFailures = tc.failures
		if got := c.nextResync(); got != tc.want {
			t.Fatalf("nextResync(failures=%d)=%s, want %s", tc.failures, got, tc.want)
		}
	}
}

// TestSalvageCompileCachesResults (item 5): a STANDING bad site fragment must not re-pay an
// isolated compile every salvage; a changed fragment re-compiles only that site.
func TestSalvageCompileCachesResults(t *testing.T) {
	c := &Controller{salvageCache: map[string]salvageEntry{}}
	opts := config.LoadOptions{EndpointResolver: noopResolver{}, AllowNoSites: true}

	good := goodSite(t)
	bad := ingress.RenderedSite{Host: "bad.example.com", Text: "bad.example.com {\n"} // unbalanced brace → won't compile
	sites := []ingress.RenderedSite{good, bad}

	cfg, _, dropped := c.salvageCompile("", sites, opts)
	if cfg == nil {
		t.Fatal("salvage should have produced a config from the good site")
	}
	_ = cfg.Close()
	if len(dropped) != 1 || dropped[0].Host != "bad.example.com" {
		t.Fatalf("expected exactly the bad site dropped, got %+v", dropped)
	}
	if c.salvageProbes != 2 {
		t.Fatalf("first salvage should compile both sites once, probes=%d", c.salvageProbes)
	}

	// Second salvage, identical texts: every site is a cache hit → no new probes.
	cfg2, _, dropped2 := c.salvageCompile("", sites, opts)
	if cfg2 != nil {
		_ = cfg2.Close()
	}
	if len(dropped2) != 1 {
		t.Fatalf("standing bad site should still be dropped, got %+v", dropped2)
	}
	if c.salvageProbes != 2 {
		t.Fatalf("a standing bad fragment must not re-pay an isolated compile, probes=%d (want 2)", c.salvageProbes)
	}

	// Changing ONLY the bad site's text re-compiles that one site (good stays cached).
	bad2 := ingress.RenderedSite{Host: "bad.example.com", Text: "bad.example.com {\n\t\n"}
	cfg3, _, _ := c.salvageCompile("", []ingress.RenderedSite{good, bad2}, opts)
	if cfg3 != nil {
		_ = cfg3.Close()
	}
	if c.salvageProbes != 3 {
		t.Fatalf("a changed fragment should recompile exactly that site, probes=%d (want 3)", c.salvageProbes)
	}
}

// goodSite renders one real, compiling site via the translator.
func goodSite(t *testing.T) ingress.RenderedSite {
	t.Helper()
	gc := gatewayClass("cadish", ControllerName)
	g := gw("prod", "gw", "cadish", "")
	rt := httpRoute("prod", "api", "gw", "example.com", "web", 80, []match{{"/", gatewayv1.PathMatchPathPrefix}})
	res := TranslateResult(Inputs{
		Classes:       []*gatewayv1.GatewayClass{gc},
		Gateways:      []*gatewayv1.Gateway{g},
		Routes:        []*gatewayv1.HTTPRoute{rt},
		serviceExists: func(ns, name string) bool { return true },
	})
	if len(res.Sites) == 0 {
		t.Fatal("translator produced no site for the good route")
	}
	return res.Sites[0]
}

// flakyApplier fails its first failsLeft ApplyConfig calls, then succeeds (recording
// successful applies + warm calls).
type flakyApplier struct {
	mu        sync.Mutex
	failsLeft int
	applied   int32
	warmed    int32
}

func (a *flakyApplier) ApplyConfig(*config.Config) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.failsLeft > 0 {
		a.failsLeft--
		return errors.New("transient apply failure")
	}
	atomic.AddInt32(&a.applied, 1)
	return nil
}
func (a *flakyApplier) MarkWarm() { atomic.AddInt32(&a.warmed, 1) }

// TestPeriodicResyncRecoversFailedApply (items 1/3): after a failed apply with NO further
// watch events, the periodic safety-net ticker must re-poke a reconcile so the retry
// eventually succeeds. Without the ticker the controller would sit on the failed apply until
// the next spec change.
func TestPeriodicResyncRecoversFailedApply(t *testing.T) {
	gc := gatewayClass("cadish", ControllerName)
	g := gw("prod", "gw", "cadish", "")
	rt := httpRoute("prod", "api", "gw", "example.com", "web", 80, []match{{"/api", gatewayv1.PathMatchPathPrefix}})
	gwcs := gwfake.NewSimpleClientset()
	mustCreate(t, gwcs, gc, g, rt)
	cs := k8sfake.NewSimpleClientset(svc("prod", "web"), sliceFor("web", "prod", "10.0.0.1", 80))

	// Fail enough applies that the one-shot startup pokes cannot cover them: only the
	// repeating periodic safety net can drive the retry to success.
	applier := &flakyApplier{failsLeft: 4}
	ctrl := New(cs, gwcs, applier, ``, Config{ResyncDebounce: 10 * time.Millisecond})
	ctrl.resyncBase = 30 * time.Millisecond // tighten the safety-net cadence for the test
	ctrl.resyncMax = 60 * time.Millisecond

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = ctrl.Run(ctx) }()

	deadline := time.Now().Add(5 * time.Second)
	for {
		if atomic.LoadInt32(&applier.applied) > 0 {
			break // the periodic re-poke drove a successful retry
		}
		if time.Now().After(deadline) {
			t.Fatal("periodic safety net never recovered the failed apply (no re-poke without events)")
		}
		time.Sleep(10 * time.Millisecond)
	}
}
