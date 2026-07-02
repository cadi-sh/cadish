package gateway

import (
	"context"
	"fmt"
	"hash/fnv"
	"log/slog"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cadi-sh/cadish/internal/config"
	"github.com/cadi-sh/cadish/internal/ingress"
	"github.com/cadi-sh/cadish/internal/k8s"
	"github.com/cadi-sh/cadish/internal/lb"
	"github.com/cadi-sh/cadish/internal/safe"
	"github.com/cadi-sh/cadish/internal/tlsacme"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/client-go/informers"
	"k8s.io/client-go/kubernetes"
	corelisters "k8s.io/client-go/listers/core/v1"
	"k8s.io/client-go/tools/cache"
	gwclient "sigs.k8s.io/gateway-api/pkg/client/clientset/versioned"
	gwinformers "sigs.k8s.io/gateway-api/pkg/client/informers/externalversions"
	gwlisters "sigs.k8s.io/gateway-api/pkg/client/listers/apis/v1"
)

const (
	// defaultDebounce coalesces a burst of watch events into one reconcile.
	defaultDebounce = 250 * time.Millisecond
	// periodicResync is the level-triggered safety-net cadence: with informer resync at 0
	// nothing re-runs reconcile between watch events, so a dropped status/config write (or a
	// stale-lister UpdateStatus conflict) would never self-heal until the next spec change.
	// A periodic poke re-reconciles so status conflicts retry and config re-applies. It also
	// re-writes status (status is written from reconcile), mirroring the Ingress status
	// writer's 30s re-publish backstop.
	periodicResync = 30 * time.Second
	// periodicResyncMax caps the exponential backoff applied to periodicResync while the
	// previous reconcile keeps FAILING, so a persistently-broken config is retried at a
	// bounded (not debounce-fast) cadence rather than hammered.
	periodicResyncMax = 5 * time.Minute
)

// Applier is the swap seam the controller drives: *server.Server satisfies it via
// Server.ApplyConfig (the SAME atomic routing swap the Ingress controller uses).
type Applier interface {
	ApplyConfig(*config.Config) error
}

// Warmer is the OPTIONAL seam the controller uses to flip the data plane's warm-readiness
// flag AFTER its FIRST successful reconcile builds the routing table from synced listers.
// *server.Server satisfies it via MarkWarm. Until marked warm the reserved /.cadish/readyz
// probe returns 503, so the pod's readiness/startup probe keeps Kubernetes from routing to
// a not-yet-reconciled pod (no rollout 404). A bare-Applier test fake that does not
// implement it simply has no warm gate. MarkWarm is idempotent, so calling it on every
// successful reconcile is safe.
type Warmer interface {
	MarkWarm()
}

// Config tunes the Gateway controller.
type Config struct {
	// Namespaces, when non-empty, restricts which namespaces' Gateways/HTTPRoutes are
	// served (informers still watch cluster-wide; reconcile filters). Empty ⇒ all.
	Namespaces []string
	// ResyncDebounce is the quiet window after the last watched change before a reconcile
	// (default 250ms).
	ResyncDebounce time.Duration
	// Kubeconfig is the explicit kubeconfig path for the resolver client (out-of-cluster).
	Kubeconfig string
	// LeaderElection enables the leader-elected status writer. When false the writer runs
	// unconditionally (single-replica / tests). Mirrors the Ingress controller; serving is
	// never gated by leadership.
	LeaderElection  bool
	LeaderNamespace string
	LeaderName      string
	// Identity uniquely names this replica for leader election (e.g. the pod name).
	Identity string
}

// Controller watches GatewayClass/Gateway/HTTPRoute (+ Layer-1 EndpointSlices), debounces
// change events, re-renders the Cadishfile and applies it via Applier. A bad render never
// takes serving down: the last good config stays live. Per-resource graceful degradation
// mirrors the Ingress controller (a bad HTTPRoute does not break others). Status is
// written back as Kubernetes conditions by a leader-elected writer (serving never gated).
type Controller struct {
	cs       kubernetes.Interface
	gwcs     gwclient.Interface
	applier  Applier
	tlsInj   TLSInjector // nil when the applier cannot accept BYO Secret certs
	warmer   Warmer      // nil when the applier cannot be marked warm (a bare-Applier test fake)
	base     string
	opts     Config
	debounce time.Duration
	log      *slog.Logger

	// resolver is Layer 1's k8s client (resolves k8s:// upstreams to ready pod IPs — the
	// SAME path the Ingress controller's backends use, D53).
	resolverClient *k8s.Client
	resolver       lb.EndpointResolver

	gwFactory   gwinformers.SharedInformerFactory
	classLister gwlisters.GatewayClassLister
	gwLister    gwlisters.GatewayLister
	routeLister gwlisters.HTTPRouteLister
	grantLister gwlisters.ReferenceGrantLister

	// coreFactory holds the Secret + Service informers (BYO TLS certs from listener
	// certificateRefs; Service existence for backendRef resolution — GW1 BackendNotFound).
	coreFactory informers.SharedInformerFactory
	secLister   corelisters.SecretLister
	svcLister   corelisters.ServiceLister

	changes chan struct{}

	mu       sync.Mutex
	lastGood string // last successfully applied rendered text (no-op swap avoidance)

	watched     int
	rejectCount int
	lastErr     string
	isLeader    atomic.Bool

	// reconcileFailures counts CONSECUTIVE failing reconciles (snapshot error, un-salvageable
	// compile, failed ApplyConfig). It drives the periodic safety-net backoff and resets to 0
	// on the first success/no-op. Touched only from the single reconcile goroutine.
	reconcileFailures int
	// resyncBase/resyncMax are the safety-net cadence and its backoff cap (defaults from the
	// consts; overridable in tests). Set once in New, read from the Run goroutine.
	resyncBase time.Duration
	resyncMax  time.Duration

	// salvageCache memoizes per-site salvage compile results keyed by site name (host) so a
	// STANDING bad site fragment does not re-pay an isolated compile every poke. The cached
	// text is compared to detect a changed fragment (→ recompile). Rebuilt each salvage to
	// bound it to the current site set. salvageProbes counts the isolated compiles actually
	// run (test observability for the cache hit path). Touched only from reconcile.
	salvageCache  map[string]salvageEntry
	salvageProbes int

	nsSet map[string]bool // resolved from opts.Namespaces (nil ⇒ all)
}

// salvageEntry is one cached per-site isolated-compile result: the rendered site text and
// whether it compiled (base + that site alone).
type salvageEntry struct {
	text string
	ok   bool
}

// Stats is a point-in-time snapshot of the controller's reconcile state.
type Stats struct {
	WatchedRoutes   int
	LastAppliedHash string
	Rejects         int
	LastError       string
	IsLeader        bool
}

// Stats returns the current reconcile snapshot (safe for concurrent use).
func (c *Controller) Stats() Stats {
	c.mu.Lock()
	defer c.mu.Unlock()
	return Stats{
		WatchedRoutes:   c.watched,
		LastAppliedHash: shortHash(c.lastGood),
		Rejects:         c.rejectCount,
		LastError:       c.lastErr,
		IsLeader:        c.isLeader.Load(),
	}
}

func shortHash(s string) string {
	if s == "" {
		return ""
	}
	h := fnv.New64a()
	_, _ = h.Write([]byte(s))
	return fmt.Sprintf("%016x", h.Sum64())
}

// New builds a Controller. cs is the core clientset (Layer-1 resolver + status writes need
// it; the gateway-api objects come from gwcs). applier is the live server; base is the
// globals-only Cadishfile (cache/admin/tls defaults — sites come from HTTPRoutes).
func New(cs kubernetes.Interface, gwcs gwclient.Interface, applier Applier, base string, opts Config) *Controller {
	d := opts.ResyncDebounce
	if d <= 0 {
		d = defaultDebounce
	}
	var nsSet map[string]bool
	if len(opts.Namespaces) > 0 {
		nsSet = make(map[string]bool, len(opts.Namespaces))
		for _, ns := range opts.Namespaces {
			nsSet[ns] = true
		}
	}
	rc := k8s.NewClientWithInterface(cs, k8s.Options{})
	gf := gwinformers.NewSharedInformerFactory(gwcs, 0)
	cf := informers.NewSharedInformerFactory(cs, 0)
	c := &Controller{
		cs:             cs,
		gwcs:           gwcs,
		applier:        applier,
		base:           base,
		opts:           opts,
		debounce:       d,
		log:            slog.Default(),
		resolverClient: rc,
		resolver:       rc.Resolver(),
		gwFactory:      gf,
		classLister:    gf.Gateway().V1().GatewayClasses().Lister(),
		gwLister:       gf.Gateway().V1().Gateways().Lister(),
		routeLister:    gf.Gateway().V1().HTTPRoutes().Lister(),
		grantLister:    gf.Gateway().V1().ReferenceGrants().Lister(),
		coreFactory:    cf,
		secLister:      cf.Core().V1().Secrets().Lister(),
		svcLister:      cf.Core().V1().Services().Lister(),
		changes:        make(chan struct{}, 1),
		resyncBase:     periodicResync,
		resyncMax:      periodicResyncMax,
		salvageCache:   map[string]salvageEntry{},
		nsSet:          nsSet,
	}
	// The live server can accept BYO Secret certs (the SAME path Ingress uses); a
	// bare-Applier test fake cannot — then Gateway BYO-Secret TLS is simply inactive.
	if inj, ok := applier.(TLSInjector); ok {
		c.tlsInj = inj
	}
	// The live server can be marked warm-ready after the first reconcile; a bare-Applier
	// test fake that does not implement Warmer simply has no warm gate.
	if wm, ok := applier.(Warmer); ok {
		c.warmer = wm
	}
	return c
}

// markWarm flips the data plane's warm-readiness flag once the routing table reflects the
// synced cluster state (a successful or no-op reconcile). Idempotent, and a no-op when the
// applier is not a Warmer. A FAILED reconcile (snapshot error, un-salvageable compile,
// failed ApplyConfig) returns before this is reached, so the pod stays NOT-ready (503)
// until a reconcile succeeds — fail-safe.
func (c *Controller) markWarm() {
	if c.warmer != nil {
		c.warmer.MarkWarm()
	}
}

// SetLogger overrides the controller's logger (defaults to slog.Default()).
func (c *Controller) SetLogger(l *slog.Logger) {
	if l != nil {
		c.log = l
	}
}

// UpdateBase swaps the base (globals-only) Cadishfile and triggers a reconcile (SIGHUP).
func (c *Controller) UpdateBase(base string) {
	c.mu.Lock()
	c.base = base
	c.mu.Unlock()
	c.poke()
}

// Run starts the informers, waits for cache sync, performs an initial reconcile, then
// reconciles on every debounced change until ctx is cancelled.
func (c *Controller) Run(ctx context.Context) error {
	if err := c.resolverClient.Start(ctx); err != nil {
		return fmt.Errorf("gateway: start resolver: %w", err)
	}

	classInf := c.gwFactory.Gateway().V1().GatewayClasses().Informer()
	gwInf := c.gwFactory.Gateway().V1().Gateways().Informer()
	routeInf := c.gwFactory.Gateway().V1().HTTPRoutes().Informer()
	grantInf := c.gwFactory.Gateway().V1().ReferenceGrants().Informer()
	secInf := c.coreFactory.Core().V1().Secrets().Informer()
	svcInf := c.coreFactory.Core().V1().Services().Informer()
	h := cache.ResourceEventHandlerFuncs{
		AddFunc:    func(any) { c.poke() },
		UpdateFunc: func(any, any) { c.poke() },
		DeleteFunc: func(any) { c.poke() },
	}
	for _, inf := range []cache.SharedIndexInformer{classInf, gwInf, routeInf, grantInf, secInf} {
		_, _ = inf.AddEventHandler(h)
	}
	// The Service informer pokes on Add/Delete (a backendRef's Service appearing/vanishing
	// flips GW1 BackendNotFound) but an UPDATE only re-reconciles when spec.Ports changed —
	// the only Service field the gateway translation consults (existence + numeric-port→name
	// resolution, CAD-11). Status writes (LB address), annotation/label churn, and other
	// cluster-wide Service updates leave the rendered config byte-identical, so poking on them
	// wastes a full reconcile. Mirrors the Layer-1 resolver's Service filter (k8s/client.go).
	_, _ = svcInf.AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc: func(any) { c.poke() },
		UpdateFunc: func(oldO, newO any) {
			if serviceUpdateNeedsReconcile(oldO, newO) {
				c.poke()
			}
		},
		DeleteFunc: func(any) { c.poke() },
	})

	c.gwFactory.Start(ctx.Done())
	c.coreFactory.Start(ctx.Done())
	if !cache.WaitForCacheSync(ctx.Done(), classInf.HasSynced, gwInf.HasSynced, routeInf.HasSynced, grantInf.HasSynced, secInf.HasSynced, svcInf.HasSynced) {
		return fmt.Errorf("gateway: informer caches failed to sync")
	}

	// The leader-elected status writer runs ALONGSIDE serving and never gates it. Panic-
	// isolated so a crash in the status writer can't take the controller process down (F5).
	safe.Go(c.log, "gateway.statusWriter", func() { c.runStatusWriter(ctx) })

	c.reconcile(ctx)

	timer := time.NewTimer(c.debounce)
	if !timer.Stop() {
		<-timer.C
	}
	resync := time.NewTimer(c.nextResync())
	defer resync.Stop()
	for {
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil
		case <-c.changes:
			timer.Reset(c.debounce)
		case <-timer.C:
			c.reconcile(ctx)
		case <-resync.C:
			// Level-triggered safety net: re-poke a reconcile so a dropped status/config write
			// (or a stale-lister UpdateStatus conflict) self-heals even with NO watch events.
			// The interval backs off while reconcile keeps failing and returns to base on
			// success (nextResync). Not leader-gated — config apply runs on every replica.
			c.poke()
			resync.Reset(c.nextResync())
		}
	}
}

// nextResync returns the safety-net interval for the next periodic poke: resyncBase while
// healthy, doubling per consecutive failed reconcile up to resyncMax. Read from the Run
// goroutine, which is also the only writer of reconcileFailures (via reconcile).
func (c *Controller) nextResync() time.Duration {
	d := c.resyncBase
	for i := 0; i < c.reconcileFailures; i++ {
		d *= 2
		if d >= c.resyncMax {
			return c.resyncMax
		}
	}
	return d
}

// serviceUpdateNeedsReconcile reports whether a Service UPDATE event should re-reconcile.
// Only spec.Ports matters to gateway translation (existence for GW1 BackendNotFound, plus
// numeric-port→name resolution, CAD-11); status writes (LB address), annotation/label churn,
// and other cluster-wide Service updates leave the rendered config byte-identical. Mirrors
// the Layer-1 resolver's Service filter (k8s/client.go). A non-Service object (defensive,
// e.g. a tombstone) reconciles rather than silently swallowing the event.
func serviceUpdateNeedsReconcile(oldO, newO any) bool {
	oldS, okOld := oldO.(*corev1.Service)
	newS, okNew := newO.(*corev1.Service)
	if !okOld || !okNew {
		return true
	}
	return !reflect.DeepEqual(oldS.Spec.Ports, newS.Spec.Ports)
}

// poke signals a pending change (non-blocking — the channel is a 1-slot coalescer).
func (c *Controller) poke() {
	select {
	case c.changes <- struct{}{}:
	default:
	}
}

// snapshot lists the watched objects (namespace-filtered for Gateways/HTTPRoutes;
// GatewayClasses are cluster-scoped).
func (c *Controller) snapshot() (Inputs, error) {
	classes, err := c.classLister.List(labels.Everything())
	if err != nil {
		return Inputs{}, fmt.Errorf("list gatewayclasses: %w", err)
	}
	gws, err := c.gwLister.List(labels.Everything())
	if err != nil {
		return Inputs{}, fmt.Errorf("list gateways: %w", err)
	}
	routes, err := c.routeLister.List(labels.Everything())
	if err != nil {
		return Inputs{}, fmt.Errorf("list httproutes: %w", err)
	}
	grants, err := c.grantLister.List(labels.Everything())
	if err != nil {
		return Inputs{}, fmt.Errorf("list referencegrants: %w", err)
	}
	in := Inputs{Classes: classes}
	for _, g := range gws {
		if c.nsSet != nil && !c.nsSet[g.Namespace] {
			continue
		}
		in.Gateways = append(in.Gateways, g)
	}
	for _, r := range routes {
		if c.nsSet != nil && !c.nsSet[r.Namespace] {
			continue
		}
		in.Routes = append(in.Routes, r)
	}
	// ReferenceGrants are matched in the TARGET namespace, so they are never namespace-
	// filtered here (a watched route in NS A may rely on a grant in NS B). The translator
	// indexes them by their own namespace.
	in.Grants = append(in.Grants, grants...)
	return in, nil
}

// reconcile snapshots the listers, renders the Cadishfile, applies it, and writes status.
// On any compile/apply error the last good config stays live. A site that breaks the
// combined compile is dropped alone (graceful degradation), mirroring the Ingress
// controller's salvage so one bad HTTPRoute never freezes all routing.
// reconcile runs one reconcile and records whether it succeeded so the periodic safety-net
// ticker can back off on persistent failure (nextResync). The reconcile body is reconcileOnce.
func (c *Controller) reconcile(ctx context.Context) {
	// Panic isolation (F5, highest blast radius): reconcileOnce processes untrusted tenant
	// Gateway/HTTPRoute specs on the Run loop's goroutine, so an unrecovered crash takes the
	// whole controller (and any co-located data plane) down. Contain it — count it as a
	// failed reconcile so the safety-net backoff still applies — rather than crashing.
	defer func() {
		if v := recover(); v != nil {
			c.reconcileFailures++
			safe.LogRecovered(c.log, "gateway.reconcile", v)
		}
	}()
	err := c.reconcileOnce(ctx)
	if err != nil {
		c.reconcileFailures++
	} else {
		c.reconcileFailures = 0
	}
}

// reconcileOnce snapshots the listers, renders the Cadishfile, applies it, and writes
// status. It returns a non-nil error when the reconcile FAILED to apply the config
// (snapshot error, un-salvageable compile, failed ApplyConfig) so reconcile can drive the
// safety-net backoff; a best-effort status-write failure is not counted (those retry via
// RetryOnConflict and the periodic poke).
func (c *Controller) reconcileOnce(ctx context.Context) error {
	in, err := c.snapshot()
	if err != nil {
		c.log.Error("gateway: snapshot", "err", err)
		return err
	}
	c.mu.Lock()
	base := c.base
	c.mu.Unlock()

	// TLS: validate each referenced kubernetes.io/tls Secret once and thread the gate into
	// the pure translator so HTTPS listeners are programmed only for a usable cert that
	// covers the listener hostname (F10). The validated PEM is injected via the SAME
	// Server.SetDynamicCerts side-channel the Ingress controller uses.
	gate := k8s.NewTLSSecretGate(c.secLister)
	in.secretUsable = gate.Usable
	in.certCovers = gate.Covers

	// Service existence gate (GW1): a backendRef to a Service that does not exist is
	// BackendNotFound. The Service lister is the SAME informer-backed read the RBAC already
	// grants (services get/list/watch). A lister error is treated as "absent" so a transient
	// read never falsely resolves a missing backend.
	in.serviceExists = func(ns, name string) bool {
		_, err := c.svcLister.Services(ns).Get(name)
		return err == nil
	}

	res := TranslateResult(in)

	// Inject the BYO certs (every reconcile, before the no-op routing check, so a Secret
	// rotation hot-swaps the served cert even when the routing text is byte-identical).
	c.injectDynamicCerts(res.SecretRefs, gate)

	combined := ingress.CombineSites(base, joinRendered(res.Sites))

	c.mu.Lock()
	c.watched = len(in.Routes)
	c.rejectCount = len(res.Rejects)
	noop := combined == c.lastGood
	c.mu.Unlock()

	loadOpts := config.LoadOptions{
		Kubeconfig:       c.opts.Kubeconfig,
		EndpointResolver: c.resolver,
		AllowNoSites:     true,
	}

	if !noop {
		cfg, cerr := config.LoadStringWithOptions("<gateway>", combined, loadOpts)
		if cerr != nil {
			// Salvage: compile each site alone, apply only those that compile, drop the rest
			// (per-resource graceful degradation). Even the salvaged config may fail to
			// compile (broken base) — then keep lastGood.
			salvaged, salvagedText, dropped := c.salvageCompile(base, res.Sites, loadOpts)
			if salvaged == nil {
				c.log.Error("gateway: generated config did not compile and could not be salvaged; keeping last good", "err", cerr)
				c.setLastErr(cerr)
				c.writeStatus(ctx, in, res)
				return cerr
			}
			c.log.Warn("gateway: dropped non-compiling site(s) and applied the rest", "dropped", len(dropped))
			cfg, combined = salvaged, salvagedText
		}
		if aerr := c.applier.ApplyConfig(cfg); aerr != nil {
			c.log.Error("gateway: ApplyConfig failed; keeping last good", "err", aerr)
			c.setLastErr(aerr)
			c.writeStatus(ctx, in, res)
			return aerr
		}
		c.mu.Lock()
		c.lastGood = combined
		c.lastErr = ""
		c.mu.Unlock()
		c.log.Info("gateway: applied config", "routes", len(in.Routes), "rejects", len(res.Rejects))
	}

	// First successful (or no-op) reconcile: the routing table now reflects the synced
	// cluster state, so mark the data plane warm-ready (idempotent). The failure paths
	// above (un-salvageable compile, failed ApplyConfig) return before here, so a pod
	// whose first reconcile fails stays NOT-ready (503) until a reconcile succeeds.
	c.markWarm()

	// Status is written every reconcile (even on a no-op routing swap) so a status-only
	// change (e.g. a new GatewayClass) is reflected. Status writing never gates serving.
	c.writeStatus(ctx, in, res)
	return nil
}

// salvageCompile compiles each rendered site in isolation (base + that one site) and
// returns a config built from ONLY the sites that compile, plus the dropped sites. Returns
// a nil config when even the salvaged config does not compile (broken base globals).
func (c *Controller) salvageCompile(base string, sites []ingress.RenderedSite, opts config.LoadOptions) (*config.Config, string, []ingress.RenderedSite) {
	var good, dropped []ingress.RenderedSite
	// Rebuild the cache fresh each salvage so it is bounded to the CURRENT site set (gone
	// sites are pruned); reuse the prior result for any site whose rendered text is unchanged
	// so a STANDING bad fragment does not re-pay an isolated compile every poke.
	old := c.salvageCache
	fresh := make(map[string]salvageEntry, len(sites))
	for _, s := range sites {
		e, hit := old[s.Host]
		if !hit || e.text != s.Text {
			c.salvageProbes++
			probe, perr := config.LoadStringWithOptions("<gateway-site>", ingress.CombineSites(base, s.Text), opts)
			if probe != nil {
				_ = probe.Close()
			}
			e = salvageEntry{text: s.Text, ok: perr == nil}
		}
		fresh[s.Host] = e
		if e.ok {
			good = append(good, s)
		} else {
			dropped = append(dropped, s)
		}
	}
	c.salvageCache = fresh
	salvagedText := ingress.CombineSites(base, joinRendered(good))
	cfg, err := config.LoadStringWithOptions("<gateway>", salvagedText, opts)
	if err != nil {
		if cfg != nil {
			_ = cfg.Close()
		}
		return nil, "", dropped
	}
	return cfg, salvagedText, dropped
}

// joinRendered concatenates the rendered site blocks in order.
func joinRendered(sites []ingress.RenderedSite) string {
	var b strings.Builder
	for _, s := range sites {
		b.WriteString(s.Text)
	}
	return b.String()
}

func (c *Controller) setLastErr(err error) {
	c.mu.Lock()
	c.lastErr = err.Error()
	c.mu.Unlock()
}

// injectDynamicCerts hot-swaps the live TLS manager's BYO dynamic cert set from the
// keypairs the gate validated this reconcile (no Secret re-read). No-op when the applier
// has no TLSInjector (a bare-Applier test fake) — Gateway BYO-Secret TLS is then inactive.
func (c *Controller) injectDynamicCerts(refs []SecretRef, gate *k8s.TLSSecretGate) {
	if c.tlsInj == nil {
		return
	}
	var certs []tlsacme.DynamicCert
	for _, ref := range refs {
		if pem, ok := gate.Good(ref.Namespace, ref.Name); ok {
			certs = append(certs, tlsacme.DynamicCert{Hosts: ref.Hosts, CertPEM: pem.Cert, KeyPEM: pem.Key})
		}
	}
	if err := c.tlsInj.SetDynamicCerts(certs); err != nil {
		c.log.Error("gateway: inject dynamic TLS certs; keeping previous set", "err", err)
		c.setLastErr(err)
	}
}
