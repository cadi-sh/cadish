package k8s

import (
	"reflect"
	"sort"
	"testing"

	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/informers"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/cadi-sh/cadish/internal/lb"
)

// epSpec is one endpoint address plus its readiness, for sliceFor.
type epSpec struct {
	ip    string
	ready *bool
}

// portSpec is one named/numbered port, for sliceFor. proto is optional; the zero value
// leaves the slice port's Protocol nil (defaulted TCP), matching most fixtures.
type portSpec struct {
	name  string
	num   int32
	proto corev1.Protocol
}

// sliceFor builds a *discoveryv1.EndpointSlice labelled for service in namespace,
// carrying the given endpoints (with readiness) and one or more ports. Its object name
// is derived from the endpoint IPs so distinct endpoint sets get distinct names.
func sliceFor(service, namespace string, eps []epSpec, ports ...portSpec) *discoveryv1.EndpointSlice {
	name := service
	endpoints := make([]discoveryv1.Endpoint, 0, len(eps))
	for _, e := range eps {
		name += "-" + replaceDots(e.ip)
		ready := e.ready
		endpoints = append(endpoints, discoveryv1.Endpoint{
			Addresses:  []string{e.ip},
			Conditions: discoveryv1.EndpointConditions{Ready: ready},
		})
	}
	slicePorts := make([]discoveryv1.EndpointPort, 0, len(ports))
	for _, port := range ports {
		pname := port.name
		pnum := port.num
		sp := discoveryv1.EndpointPort{Name: &pname, Port: &pnum}
		if port.proto != "" {
			proto := port.proto
			sp.Protocol = &proto
		}
		slicePorts = append(slicePorts, sp)
	}
	return &discoveryv1.EndpointSlice{
		ObjectMeta: metav1.ObjectMeta{
			Name:      name,
			Namespace: namespace,
			Labels:    map[string]string{serviceNameLabel: service},
		},
		AddressType: discoveryv1.AddressTypeIPv4,
		Endpoints:   endpoints,
		Ports:       slicePorts,
	}
}

// serviceFor builds a *corev1.Service exposing the given (name, port, targetPort)
// triples — the spec the CAD-11 number→name translation reads.
func serviceFor(name, namespace string, ports ...corev1.ServicePort) *corev1.Service {
	return &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: namespace},
		Spec:       corev1.ServiceSpec{Ports: ports},
	}
}

func replaceDots(s string) string {
	b := []byte(s)
	for i := range b {
		if b[i] == '.' {
			b[i] = 'x'
		}
	}
	return string(b)
}

// newTestEndpointCache builds an EndpointCache backed by EndpointSlice + Service
// informers over a fake clientset seeded with slices (and optionally Services, for
// the CAD-11 numeric multi-port translation), started and synced.
func newTestEndpointCache(t *testing.T, slices []*discoveryv1.EndpointSlice, services ...*corev1.Service) *EndpointCache {
	t.Helper()
	var objs []runtime.Object
	for _, s := range slices {
		objs = append(objs, s)
	}
	for _, s := range services {
		objs = append(objs, s)
	}
	cs := fake.NewSimpleClientset(objs...)
	f := informers.NewSharedInformerFactory(cs, 0)
	cache := &EndpointCache{
		slices:   f.Discovery().V1().EndpointSlices().Lister(),
		services: f.Core().V1().Services().Lister(),
	}
	// Register the informers before Start so they are populated.
	f.Discovery().V1().EndpointSlices().Informer()
	f.Core().V1().Services().Informer()
	stop := make(chan struct{})
	t.Cleanup(func() { close(stop) })
	f.Start(stop)
	f.WaitForCacheSync(stop)
	return cache
}

// normalize sorts endpoints by IP then Port so equality checks are order-stable.
func normalize(eps []lb.Endpoint) []lb.Endpoint {
	out := append([]lb.Endpoint(nil), eps...)
	sort.Slice(out, func(i, j int) bool {
		if out[i].IP != out[j].IP {
			return out[i].IP < out[j].IP
		}
		return out[i].Port < out[j].Port
	})
	return out
}

func TestEndpointCache(t *testing.T) {
	ready, notReady := true, false
	slices := []*discoveryv1.EndpointSlice{
		sliceFor("web", "prod", []epSpec{
			{ip: "10.0.0.1", ready: &ready},
			{ip: "10.0.0.2", ready: &notReady}, // excluded
		}, portSpec{name: "http", num: 8080}),
		sliceFor("web", "prod", []epSpec{
			{ip: "10.0.0.3", ready: &ready},
			{ip: "10.0.0.1", ready: &ready}, // dup across slices -> deduped
		}, portSpec{name: "http", num: 8080}),
	}
	cache := newTestEndpointCache(t, slices)

	t.Run("named port, ready-only, deduped", func(t *testing.T) {
		eps, err := cache.Endpoints("prod", "web", "http")
		if err != nil {
			t.Fatal(err)
		}
		got := normalize(eps) // sort by IP:Port
		want := []lb.Endpoint{{IP: "10.0.0.1", Port: 8080}, {IP: "10.0.0.3", Port: 8080}}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("got %+v want %+v", got, want)
		}
	})
	t.Run("numeric port passthrough", func(t *testing.T) {
		eps, _ := cache.Endpoints("prod", "web", "8080")
		if len(eps) != 2 {
			t.Fatalf("want 2 got %d", len(eps))
		}
	})
	t.Run("namespace scoping", func(t *testing.T) {
		eps, _ := cache.Endpoints("staging", "web", "http")
		if len(eps) != 0 {
			t.Fatalf("want 0 cross-namespace, got %d", len(eps))
		}
	})
	t.Run("unknown named port errors", func(t *testing.T) {
		if _, err := cache.Endpoints("prod", "web", "grpc"); err == nil {
			t.Fatal("expected error for unknown named port")
		}
	})
}

// TestEndpointCacheNumericTargetPort guards K8S-PORT: a single-port Service that maps
// its port number to a different container/target port (the standard `port: 80 ->
// targetPort: 8080`) must dial the real endpoint port (8080), not the requested Service
// port number (80). Referencing the backend by the numeric Service port previously dialed
// :80 and 502'd.
func TestEndpointCacheNumericTargetPort(t *testing.T) {
	ready := true
	slices := []*discoveryv1.EndpointSlice{
		// Service port 80 -> targetPort 8080: the slice carries only the endpoint port.
		sliceFor("web", "prod", []epSpec{{ip: "10.0.0.1", ready: &ready}}, portSpec{name: "http", num: 8080}),
	}
	want := []lb.Endpoint{{IP: "10.0.0.1", Port: 8080}}

	t.Run("without the Service in cache (slice-only heuristic)", func(t *testing.T) {
		cache := newTestEndpointCache(t, slices)
		eps, err := cache.Endpoints("prod", "web", "80") // referenced by the Service port number
		if err != nil {
			t.Fatal(err)
		}
		if got := normalize(eps); !reflect.DeepEqual(got, want) {
			t.Fatalf("numeric Service port should map to the endpoint port: got %+v want %+v", got, want)
		}
	})
	t.Run("with the Service in cache (name translation)", func(t *testing.T) {
		svc := serviceFor("web", "prod", corev1.ServicePort{Name: "http", Port: 80})
		cache := newTestEndpointCache(t, slices, svc)
		eps, err := cache.Endpoints("prod", "web", "80")
		if err != nil {
			t.Fatal(err)
		}
		if got := normalize(eps); !reflect.DeepEqual(got, want) {
			t.Fatalf("numeric Service port should map to the endpoint port: got %+v want %+v", got, want)
		}
	})
}

// TestResolvePort exercises the port-mapping logic directly across the cases the
// EndpointSlice can and cannot disambiguate on its own, and the CAD-11 path where the
// Service spec has translated the numeric reference to a port NAME.
func TestResolvePort(t *testing.T) {
	str := func(s string) *string { return &s }
	i32 := func(n int32) *int32 { return &n }
	singlePort := &discoveryv1.EndpointSlice{Ports: []discoveryv1.EndpointPort{{Name: str("http"), Port: i32(8080)}}}
	unnamedPort := &discoveryv1.EndpointSlice{Ports: []discoveryv1.EndpointPort{{Port: i32(8080)}}}
	multiPort := &discoveryv1.EndpointSlice{Ports: []discoveryv1.EndpointPort{
		{Name: str("http"), Port: i32(8080)},
		{Name: str("metrics"), Port: i32(9090)},
	}}

	cases := []struct {
		name     string
		slice    *discoveryv1.EndpointSlice
		port     string
		portName string
		haveName bool
		wantNum  int
		wantOK   bool
	}{
		{"numeric single-port maps to endpoint port", singlePort, "80", "", false, 8080, true},
		{"numeric single-port equal to endpoint", singlePort, "8080", "", false, 8080, true},
		{"named single-port", singlePort, "http", "", false, 8080, true},
		{"named known multi-port", multiPort, "metrics", "", false, 9090, true},
		{"named unknown", singlePort, "grpc", "", false, 0, false},
		// Multi-port referenced by number, Service spec unavailable: cannot be
		// disambiguated from the slice alone (the slice keys ports by name, not by
		// Service port number) — fall back to the requested number rather than guess
		// wrong. Degraded pre-CAD-11 behavior, kept for missing Service/RBAC.
		{"numeric multi-port without Service falls back to verbatim", multiPort, "80", "", false, 80, true},
		// CAD-11: the Service spec translated the number to a name — multi-port
		// slices resolve to the RIGHT endpoint port.
		{"numeric multi-port via Service name http", multiPort, "80", "http", true, 8080, true},
		{"numeric multi-port via Service name metrics", multiPort, "9090", "metrics", true, 9090, true},
		{"numeric via Service name absent from slice skips slice", multiPort, "443", "grpc", true, 0, false},
		{"numeric single-port via Service name", singlePort, "80", "http", true, 8080, true},
		{"numeric unnamed single-port via empty Service name", unnamedPort, "80", "", true, 8080, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			num, ok := resolvePort(c.slice, c.port, c.portName, c.haveName)
			if num != c.wantNum || ok != c.wantOK {
				t.Fatalf("resolvePort(%q, %q, %v) = (%d,%v) want (%d,%v)",
					c.port, c.portName, c.haveName, num, ok, c.wantNum, c.wantOK)
			}
		})
	}
}

// TestEndpointCacheMultiPortServiceByNumber guards CAD-11: a MULTI-port Service
// referenced by Service port NUMBER must resolve to the right endpoint (target) port
// via the Service spec's number→name translation — EndpointSlices key ports by name
// only, so before the Service watch cadish dialed the virtual Service port and 502'd.
func TestEndpointCacheMultiPortServiceByNumber(t *testing.T) {
	ready := true
	slices := []*discoveryv1.EndpointSlice{
		sliceFor("web", "prod", []epSpec{{ip: "10.0.0.1", ready: &ready}},
			portSpec{name: "http", num: 8080}, portSpec{name: "metrics", num: 9091}),
	}
	svc := serviceFor("web", "prod",
		corev1.ServicePort{Name: "http", Port: 80},
		corev1.ServicePort{Name: "metrics", Port: 9090},
	)
	cache := newTestEndpointCache(t, slices, svc)

	t.Run("numeric ref picks the matching target port", func(t *testing.T) {
		eps, err := cache.Endpoints("prod", "web", "80")
		if err != nil {
			t.Fatal(err)
		}
		want := []lb.Endpoint{{IP: "10.0.0.1", Port: 8080}}
		if got := normalize(eps); !reflect.DeepEqual(got, want) {
			t.Fatalf("port 80 should dial the http target port: got %+v want %+v", got, want)
		}
	})
	t.Run("numeric ref to the second port", func(t *testing.T) {
		eps, err := cache.Endpoints("prod", "web", "9090")
		if err != nil {
			t.Fatal(err)
		}
		want := []lb.Endpoint{{IP: "10.0.0.1", Port: 9091}}
		if got := normalize(eps); !reflect.DeepEqual(got, want) {
			t.Fatalf("port 9090 should dial the metrics target port: got %+v want %+v", got, want)
		}
	})
	t.Run("named ref still works", func(t *testing.T) {
		eps, err := cache.Endpoints("prod", "web", "metrics")
		if err != nil {
			t.Fatal(err)
		}
		want := []lb.Endpoint{{IP: "10.0.0.1", Port: 9091}}
		if got := normalize(eps); !reflect.DeepEqual(got, want) {
			t.Fatalf("named metrics: got %+v want %+v", got, want)
		}
	})
	t.Run("multi-protocol same number prefers the TCP entry", func(t *testing.T) {
		// A Service may expose the SAME number under several protocols (port+protocol
		// uniqueness, the classic `53/UDP` + `53/TCP` DNS pair). cadish only dials TCP,
		// so a numeric reference must translate to the TCP entry's name — first-match
		// would pick whichever protocol is listed first (UDP here, deliberately).
		ready := true
		slices := []*discoveryv1.EndpointSlice{
			sliceFor("dns", "prod", []epSpec{{ip: "10.0.1.1", ready: &ready}},
				portSpec{name: "dns-udp", num: 5353, proto: corev1.ProtocolUDP},
				portSpec{name: "dns-tcp", num: 5354, proto: corev1.ProtocolTCP}),
		}
		svc := serviceFor("dns", "prod",
			corev1.ServicePort{Name: "dns-udp", Port: 53, Protocol: corev1.ProtocolUDP},
			corev1.ServicePort{Name: "dns-tcp", Port: 53, Protocol: corev1.ProtocolTCP},
		)
		cache := newTestEndpointCache(t, slices, svc)

		if name, ok := cache.servicePortName("prod", "dns", "53"); !ok || name != "dns-tcp" {
			t.Fatalf("servicePortName(53) = (%q,%v), want the TCP entry (dns-tcp,true)", name, ok)
		}
		eps, err := cache.Endpoints("prod", "dns", "53")
		if err != nil {
			t.Fatal(err)
		}
		want := []lb.Endpoint{{IP: "10.0.1.1", Port: 5354}}
		if got := normalize(eps); !reflect.DeepEqual(got, want) {
			t.Fatalf("port 53 should dial the TCP target port: got %+v want %+v", got, want)
		}
	})
	t.Run("number not on the Service falls back verbatim", func(t *testing.T) {
		// No Service port 443 ⇒ no name translation ⇒ multi-port slice falls back to
		// the requested number (degraded pre-CAD-11 behavior, never an error).
		eps, err := cache.Endpoints("prod", "web", "443")
		if err != nil {
			t.Fatal(err)
		}
		want := []lb.Endpoint{{IP: "10.0.0.1", Port: 443}}
		if got := normalize(eps); !reflect.DeepEqual(got, want) {
			t.Fatalf("unknown number: got %+v want %+v", got, want)
		}
	})
}
