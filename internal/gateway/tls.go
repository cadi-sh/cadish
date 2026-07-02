package gateway

import (
	"github.com/cadi-sh/cadish/internal/tlsacme"
)

// TLSInjector is the OPTIONAL typed side-channel for BYO TLS Secret certs referenced by a
// Gateway HTTPS listener's certificateRefs. *server.Server satisfies it via SetDynamicCerts
// — the SAME hot-swap dynamic-cert mechanism the Ingress controller uses, so a Gateway BYO
// cert is registered exactly like an Ingress spec.tls Secret cert (one TLS manager, keyed by
// SNI host). A bare-Applier test fake that does not implement it simply disables BYO-Secret
// TLS for Gateway listeners (the listener is then acknowledged-but-not-programmed).
type TLSInjector interface {
	SetDynamicCerts([]tlsacme.DynamicCert) error
}

// The BYO TLS Secret validation gate (formerly a verbatim-duplicated `tlsSecretGate` here
// and in the Ingress controller) now lives in one place: k8s.TLSSecretGate. See
// internal/k8s/tlssecret.go.
