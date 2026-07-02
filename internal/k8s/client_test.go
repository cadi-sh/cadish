package k8s

import (
	"context"
	"reflect"
	"sync/atomic"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/cadi-sh/cadish/internal/lb"
)

func TestClientStartAndSync(t *testing.T) {
	ready := true
	cs := fake.NewSimpleClientset(
		sliceFor("web", "prod", []epSpec{{ip: "10.0.0.1", ready: &ready}}, portSpec{name: "http", num: 8080}),
	)
	c := NewClientWithInterface(cs, Options{SyncTimeout: 5 * time.Second})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := c.Start(ctx); err != nil {
		t.Fatalf("start: %v", err)
	}
	eps, err := c.Cache().Endpoints("prod", "web", "http")
	if err != nil || len(eps) != 1 {
		t.Fatalf("eps=%v err=%v", eps, err)
	}
}

func TestClientOnServiceChangeFires(t *testing.T) {
	cs := fake.NewSimpleClientset()
	c := NewClientWithInterface(cs, Options{SyncTimeout: 5 * time.Second})
	got := make(chan [2]string, 4)
	c.OnServiceChange(func(ns, svc string) { got <- [2]string{ns, svc} })
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := c.Start(ctx); err != nil {
		t.Fatal(err)
	}
	ready := true
	_, _ = cs.DiscoveryV1().EndpointSlices("prod").Create(ctx,
		sliceFor("web", "prod", []epSpec{{ip: "10.0.0.9", ready: &ready}}, portSpec{name: "http", num: 80}),
		metav1.CreateOptions{})
	select {
	case ev := <-got:
		if ev != [2]string{"prod", "web"} {
			t.Fatalf("got %v", ev)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("OnServiceChange never fired")
	}
}

// TestClientOnServiceChangeUnregister is the FIX-4 leak guard: the cancel func returned
// by OnServiceChange must remove the listener (the registry was previously append-only,
// pinning every dead pool's listener forever). After cancel the listener count returns to
// baseline and the listener no longer fires.
func TestClientOnServiceChangeUnregister(t *testing.T) {
	cs := fake.NewSimpleClientset()
	c := NewClientWithInterface(cs, Options{SyncTimeout: 5 * time.Second})
	if c.listenerCount() != 0 {
		t.Fatalf("baseline listener count should be 0, got %d", c.listenerCount())
	}
	var fires int32
	cancel := c.OnServiceChange(func(_, _ string) { atomic.AddInt32(&fires, 1) })
	if c.listenerCount() != 1 {
		t.Fatalf("after register want 1 listener, got %d", c.listenerCount())
	}
	c.fire("prod", "web")
	if atomic.LoadInt32(&fires) != 1 {
		t.Fatalf("listener should have fired once, got %d", atomic.LoadInt32(&fires))
	}
	cancel()
	if c.listenerCount() != 0 {
		t.Fatalf("after cancel listener count should return to baseline 0, got %d", c.listenerCount())
	}
	c.fire("prod", "web") // must NOT reach the cancelled listener
	if got := atomic.LoadInt32(&fires); got != 1 {
		t.Fatalf("cancelled listener fired again: count=%d", got)
	}
	cancel() // idempotent
	if c.listenerCount() != 0 {
		t.Fatalf("second cancel changed count: %d", c.listenerCount())
	}
}

// TestClientServiceEventsFire (CAD-11) verifies the Service watch pokes listeners on
// add/delete and on spec.Ports changes — a numeric reference to a multi-port Service
// resolves through the Service spec, so a port change alters the answer without the
// slices moving — while an update that leaves spec.Ports unchanged (status/annotation
// churn) is filtered out.
func TestClientServiceEventsFire(t *testing.T) {
	cs := fake.NewSimpleClientset()
	c := NewClientWithInterface(cs, Options{SyncTimeout: 5 * time.Second})
	got := make(chan [2]string, 8)
	c.OnServiceChange(func(ns, svc string) { got <- [2]string{ns, svc} })
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := c.Start(ctx); err != nil {
		t.Fatal(err)
	}

	waitPoke := func(step string) {
		t.Helper()
		select {
		case ev := <-got:
			if ev != [2]string{"prod", "web"} {
				t.Fatalf("%s: poke for %v, want [prod web]", step, ev)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("%s: no poke fired", step)
		}
	}

	svc := serviceFor("web", "prod", corev1.ServicePort{Name: "http", Port: 80})
	if _, err := cs.CoreV1().Services("prod").Create(ctx, svc, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	waitPoke("create")

	// Annotation-only update: spec.Ports unchanged ⇒ filtered, no poke.
	svc2 := svc.DeepCopy()
	svc2.Annotations = map[string]string{"noise": "1"}
	if _, err := cs.CoreV1().Services("prod").Update(ctx, svc2, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	// Port renumber ⇒ poke. (Issued right after the filtered update; receiving exactly
	// one poke below also proves the annotation update did not fire.)
	svc3 := svc2.DeepCopy()
	svc3.Spec.Ports = []corev1.ServicePort{{Name: "http", Port: 81}}
	if _, err := cs.CoreV1().Services("prod").Update(ctx, svc3, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	waitPoke("port renumber")
	select {
	case ev := <-got:
		t.Fatalf("filtered annotation update fired a poke: %v", ev)
	case <-time.After(300 * time.Millisecond):
	}

	if err := cs.CoreV1().Services("prod").Delete(ctx, "web", metav1.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	waitPoke("delete")
}

// TestClientServicePortRenumberReresolves (CAD-11, end to end over the fake clientset):
// renumbering a multi-port Service's port changes which endpoint (target) port a
// numeric reference resolves to, with the slices untouched.
func TestClientServicePortRenumberReresolves(t *testing.T) {
	ready := true
	slice := sliceFor("web", "prod", []epSpec{{ip: "10.0.0.1", ready: &ready}},
		portSpec{name: "http", num: 8080}, portSpec{name: "metrics", num: 9091})
	svc := serviceFor("web", "prod",
		corev1.ServicePort{Name: "http", Port: 80},
		corev1.ServicePort{Name: "metrics", Port: 9090},
	)
	cs := fake.NewSimpleClientset(slice, svc)
	c := NewClientWithInterface(cs, Options{SyncTimeout: 5 * time.Second})
	poked := make(chan struct{}, 4)
	c.OnServiceChange(func(ns, s string) {
		if ns == "prod" && s == "web" {
			poked <- struct{}{}
		}
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := c.Start(ctx); err != nil {
		t.Fatal(err)
	}

	eps, err := c.Cache().Endpoints("prod", "web", "80")
	if err != nil {
		t.Fatal(err)
	}
	if want := []lb.Endpoint{{IP: "10.0.0.1", Port: 8080}}; !reflect.DeepEqual(eps, want) {
		t.Fatalf("before renumber: got %+v want %+v", eps, want)
	}

	// Renumber: port 80 now serves the metrics target. The watch must poke, and a
	// re-resolve must land on 9091.
	renum := svc.DeepCopy()
	renum.Spec.Ports = []corev1.ServicePort{
		{Name: "metrics", Port: 80},
		{Name: "http", Port: 8080},
	}
	if _, err := cs.CoreV1().Services("prod").Update(ctx, renum, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-poked:
	case <-time.After(3 * time.Second):
		t.Fatal("Service port renumber never poked the watcher")
	}
	// The poke and the lister update are both async off the same informer; poll briefly
	// for the re-resolve result.
	deadline := time.Now().Add(3 * time.Second)
	for {
		eps, err = c.Cache().Endpoints("prod", "web", "80")
		if err == nil && reflect.DeepEqual(eps, []lb.Endpoint{{IP: "10.0.0.1", Port: 9091}}) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("after renumber: got %+v err=%v, want [{10.0.0.1 9091}]", eps, err)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// TestClientStartIdempotent verifies a second Start is a no-op: it neither
// re-registers the event handler (which would double-fire pokes) nor errors.
func TestClientStartIdempotent(t *testing.T) {
	cs := fake.NewSimpleClientset()
	c := NewClientWithInterface(cs, Options{SyncTimeout: 5 * time.Second})
	var fires int32
	c.OnServiceChange(func(_, _ string) { atomic.AddInt32(&fires, 1) })
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := c.Start(ctx); err != nil {
		t.Fatalf("first start: %v", err)
	}
	if err := c.Start(ctx); err != nil {
		t.Fatalf("second start (should be a no-op): %v", err)
	}
	ready := true
	_, _ = cs.DiscoveryV1().EndpointSlices("prod").Create(ctx,
		sliceFor("web", "prod", []epSpec{{ip: "10.0.0.9", ready: &ready}}, portSpec{name: "http", num: 80}),
		metav1.CreateOptions{})
	// Give the (single) handler time to fire, then assert it fired exactly once.
	time.Sleep(300 * time.Millisecond)
	if got := atomic.LoadInt32(&fires); got != 1 {
		t.Fatalf("poke fired %d times, want exactly 1 (handler registered twice?)", got)
	}
}
