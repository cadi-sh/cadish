package k8s

import (
	"fmt"
	"strconv"

	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	"k8s.io/apimachinery/pkg/labels"
	corelisters "k8s.io/client-go/listers/core/v1"
	discoverylisters "k8s.io/client-go/listers/discovery/v1"

	"github.com/cadi-sh/cadish/internal/lb"
)

// serviceNameLabel is the well-known label EndpointSlices carry to associate with
// their Service.
const serviceNameLabel = "kubernetes.io/service-name"

// EndpointCache resolves (namespace, service, port) to ready pod endpoints by
// reading the warm EndpointSlice informer cache (no API call per resolve). Named
// ports are mapped to numbers from the slices' own port list; a NUMERIC reference
// to a MULTI-port Service is first translated to the Service port's name via the
// warm Service informer cache (CAD-11), because slices key ports by name only.
type EndpointCache struct {
	slices   discoverylisters.EndpointSliceLister
	services corelisters.ServiceLister
}

// Endpoints returns the ready endpoints for service in namespace at port (a number
// passed through, or a named port resolved via the slice's port list). It unions
// across the service's EndpointSlices and de-duplicates by IP:port.
func (c *EndpointCache) Endpoints(namespace, service, port string) ([]lb.Endpoint, error) {
	sel := labels.SelectorFromSet(labels.Set{serviceNameLabel: service})
	slices, err := c.slices.EndpointSlices(namespace).List(sel)
	if err != nil {
		return nil, err
	}
	// A numeric reference is translated to the Service port's NAME from the Service
	// spec when available, so multi-port slices (keyed by name only) can be
	// disambiguated. ok=false falls back to resolvePort's slice-only heuristics.
	portName, havePortName := c.servicePortName(namespace, service, port)
	seen := make(map[string]struct{})
	var out []lb.Endpoint
	portFound := false
	for _, s := range slices {
		num, ok := resolvePort(s, port, portName, havePortName)
		if !ok {
			continue // this slice doesn't expose the requested port
		}
		portFound = true
		for _, ep := range s.Endpoints {
			if ep.Conditions.Ready == nil || !*ep.Conditions.Ready {
				continue
			}
			for _, ip := range ep.Addresses {
				key := ip + ":" + strconv.Itoa(num)
				if _, dup := seen[key]; dup {
					continue
				}
				seen[key] = struct{}{}
				out = append(out, lb.Endpoint{IP: ip, Port: num})
			}
		}
	}
	if len(slices) > 0 && !portFound && !numeric(port) {
		// Slices exist but none exposed the named port — a config/runtime mismatch.
		// (A named port that DOES exist but currently has zero ready pods returns an
		// empty set, not an error, so the pool drops to 503 rather than retaining.)
		return nil, fmt.Errorf("k8s: service %s/%s exposes no port named %q", namespace, service, port)
	}
	return out, nil
}

// servicePortName translates a NUMERIC Service-port reference to that Service port's
// NAME, read from the warm Service informer cache (CAD-11). EndpointSlices key their
// ports by the Service port name, never its number, so this is the only way to pick
// the right endpoint port of a multi-port Service referenced by number. ok is false
// when the reference is not numeric, no Service lister is wired (tests over the bare
// cache), the Service is not (yet) in the cache, or no spec port carries that number —
// resolvePort then falls back to its slice-only heuristics (the pre-Service-watch
// behavior).
func (c *EndpointCache) servicePortName(namespace, service, port string) (name string, ok bool) {
	n, err := strconv.Atoi(port)
	if err != nil || c.services == nil {
		return "", false
	}
	svc, err := c.services.Services(namespace).Get(service)
	if err != nil {
		return "", false
	}
	// Several spec ports may share a number across protocols (port+protocol uniqueness,
	// e.g. `53/UDP` + `53/TCP`). cadish only dials TCP, so prefer the TCP entry (an
	// unset Protocol defaults to TCP); without one, keep the first match (the previous
	// behavior).
	var fallback string
	haveFallback := false
	for _, p := range svc.Spec.Ports {
		if int(p.Port) != n {
			continue
		}
		if p.Protocol == "" || p.Protocol == corev1.ProtocolTCP {
			return p.Name, true // "" for the unnamed single-port case
		}
		if !haveFallback {
			fallback, haveFallback = p.Name, true
		}
	}
	return fallback, haveFallback
}

// resolvePort maps the requested port (a numeric Service port or a named port) to the
// actual endpoint (target) port to dial, using the slice's own port list.
//
// EndpointSlice ports carry the resolved endpoint port keyed by the Service port NAME,
// not its number. cadish dials pod endpoints directly, so it must use the endpoint
// port, never the virtual Service port number. A numeric reference is resolved as:
//
//  1. portName (the Service-spec translation from servicePortName, havePortName=true):
//     match the slice port with that name — correct even for a multi-port Service
//     (CAD-11). ok is false when this slice does not expose that port.
//  2. No Service spec available: a single-port slice maps to its one endpoint port
//     (single-port Service, incl. the standard `port: 80 -> targetPort: 8080` remap,
//     K8S-PORT); a multi-port (or portless) slice cannot be disambiguated, so fall
//     back to the requested number rather than guess the wrong endpoint.
//
// A named reference is matched exactly. ok is false when a named port is not found on
// this slice.
func resolvePort(s *discoveryv1.EndpointSlice, port, portName string, havePortName bool) (int, bool) {
	if n, err := strconv.Atoi(port); err == nil {
		if havePortName {
			// The Service spec told us the port's name — match it on this slice,
			// preferring a TCP entry (nil/unset Protocol defaults to TCP) should the
			// name ever map to several protocols; cadish only dials TCP. With no TCP
			// entry, keep the first name match (the previous behavior).
			fallback, haveFallback := 0, false
			for _, p := range s.Ports {
				if slicePortName(p) != portName || p.Port == nil {
					continue
				}
				if p.Protocol == nil || *p.Protocol == corev1.ProtocolTCP {
					return int(*p.Port), true
				}
				if !haveFallback {
					fallback, haveFallback = int(*p.Port), true
				}
			}
			if haveFallback {
				return fallback, true
			}
			// A slice of a multi-port Service may carry only a subset of the ports;
			// skip it rather than dial the virtual Service port number.
			return 0, false
		}
		// Numeric Service-port reference without the Service spec: map to the real
		// endpoint port when the slice exposes exactly one port.
		if len(s.Ports) == 1 && s.Ports[0].Port != nil {
			return int(*s.Ports[0].Port), true
		}
		// Multi-port (or portless) slice: cannot map a Service port number from the slice
		// alone — fall back to the requested number rather than guess the wrong endpoint.
		return n, true
	}
	for _, p := range s.Ports {
		if p.Name != nil && *p.Name == port && p.Port != nil {
			return int(*p.Port), true
		}
	}
	return 0, false
}

// slicePortName normalizes a slice port's optional name (nil ⇒ "", the unnamed
// single-port case).
func slicePortName(p discoveryv1.EndpointPort) string {
	if p.Name == nil {
		return ""
	}
	return *p.Name
}

func numeric(port string) bool { _, err := strconv.Atoi(port); return err == nil }
