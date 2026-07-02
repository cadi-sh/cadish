package ingress

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cadi-sh/cadish/internal/config"
	networkingv1 "k8s.io/api/networking/v1"
	"k8s.io/client-go/kubernetes/fake"
)

// TestNextResyncBackoff (item 3): the periodic safety-net interval is the base while healthy
// and doubles per consecutive failure up to the cap.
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
	bad := RenderedSite{Host: "bad.example.com", Text: "bad.example.com {\n"} // unbalanced brace → won't compile
	sites := []RenderedSite{good, bad}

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
	bad2 := RenderedSite{Host: "bad.example.com", Text: "bad.example.com {\n\t\n"}
	cfg3, _, _ := c.salvageCompile("", []RenderedSite{good, bad2}, opts)
	if cfg3 != nil {
		_ = cfg3.Close()
	}
	if c.salvageProbes != 3 {
		t.Fatalf("a changed fragment should recompile exactly that site, probes=%d (want 3)", c.salvageProbes)
	}
}

// goodSite renders one real, compiling site via the translator.
func goodSite(t *testing.T) RenderedSite {
	t.Helper()
	ing := ingress("prod", "site", "example.com", []pathRule{{path: "/", pathType: prefix, svc: "web", port: 80}})
	sites, rej := TranslateSites(Inputs{Ingresses: []*networkingv1.Ingress{ing}, ClassName: "cadish"})
	if len(rej) != 0 || len(sites) == 0 {
		t.Fatalf("translator produced no clean site: rejects=%v sites=%d", rej, len(sites))
	}
	return sites[0]
}

// flakyApplier fails its first failsLeft ApplyConfig calls, then succeeds (recording
// successful applies). It also implements Warmer.
type flakyApplier struct {
	mu        sync.Mutex
	failsLeft int
	applied   int32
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
func (a *flakyApplier) MarkWarm() {}

// TestPeriodicResyncRecoversFailedApply (item 3): after a failed apply with NO further watch
// events, the periodic safety-net ticker must re-poke a reconcile so the retry eventually
// succeeds. Without the ticker the controller would sit on the failed apply (no publish
// service ⇒ no status writer) until the next spec change.
func TestPeriodicResyncRecoversFailedApply(t *testing.T) {
	ready := true
	cs := fake.NewSimpleClientset(
		ingress("prod", "site", "example.com", []pathRule{{path: "/", pathType: prefix, svc: "web", port: 80}}),
		sliceFor("web", "prod", []epSpec{{ip: "10.0.0.1", ready: &ready}}, portSpec{name: "", num: 80}),
	)
	applier := &flakyApplier{failsLeft: 3}
	ctrl := New(cs, applier, ``, Config{ClassName: "cadish", ResyncDebounce: 10 * time.Millisecond})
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
