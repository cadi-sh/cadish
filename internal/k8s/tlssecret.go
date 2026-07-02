package k8s

import (
	"crypto/tls"
	"crypto/x509"
	"strings"

	corelisters "k8s.io/client-go/listers/core/v1"
)

// CertPEM is a validated BYO keypair (the raw Secret bytes) plus the parsed leaf,
// threaded from the per-reconcile validation gate to injection so the keypair is read and
// parsed once.
type CertPEM struct {
	Cert, Key []byte
	Leaf      *x509.Certificate
}

// TLSSecretGate validates each referenced kubernetes.io/tls Secret ONCE per reconcile. It
// is the single implementation shared by the Ingress and Gateway controllers (formerly a
// verbatim-duplicated `tlsSecretGate` in each): Usable parses tls.crt/tls.key and reports
// whether it is a usable keypair; Covers answers per-host SAN coverage (F10) from the
// cached leaf. A present-but-CORRUPT Secret is reported UNUSABLE, so its host falls through
// to ACME issuance (design D61: "absent OR unusable → ACME") rather than being classified
// BYO and left dark. The validated PEM is cached in `good` and reused by injection (no
// re-read, no re-parse); `bad` records present-but-unparseable Secrets for warning Events.
type TLSSecretGate struct {
	sec  corelisters.SecretLister
	good map[string]CertPEM // ns/name → validated keypair PEM
	bad  map[string]string  // ns/name → parse error (present but corrupt)
}

// NewTLSSecretGate builds a gate reading Secrets from sec.
func NewTLSSecretGate(sec corelisters.SecretLister) *TLSSecretGate {
	return &TLSSecretGate{sec: sec, good: map[string]CertPEM{}, bad: map[string]string{}}
}

// Usable reports whether ns/name is an existing Secret carrying a PARSEABLE TLS keypair.
// It is memoized so a Secret referenced by several Ingresses/listeners is parsed only once.
// A missing, non-TLS, or corrupt Secret reports false (→ the host falls back to ACME).
func (g *TLSSecretGate) Usable(ns, name string) bool {
	if g == nil || g.sec == nil {
		return false
	}
	k := ns + "/" + name
	if _, ok := g.good[k]; ok {
		return true
	}
	if _, ok := g.bad[k]; ok {
		return false
	}
	s, err := g.sec.Secrets(ns).Get(name)
	if err != nil || s == nil {
		return false // missing → ACME
	}
	crt, key := s.Data["tls.crt"], s.Data["tls.key"]
	if len(crt) == 0 || len(key) == 0 {
		return false // not a TLS Secret → ACME
	}
	pair, perr := tls.X509KeyPair(crt, key)
	if perr != nil {
		g.bad[k] = perr.Error() // present but corrupt → UNUSABLE → ACME (D61)
		return false
	}
	// Parse the leaf so the gate can answer per-host SAN coverage (F10) without a re-parse.
	// tls.X509KeyPair leaves Leaf nil; the first chain entry is the leaf.
	var leaf *x509.Certificate
	if len(pair.Certificate) > 0 {
		if lf, lerr := x509.ParseCertificate(pair.Certificate[0]); lerr == nil {
			leaf = lf
		}
	}
	g.good[k] = CertPEM{Cert: crt, Key: key, Leaf: leaf}
	return true
}

// Covers reports whether the Secret ns/name's certificate SANs cover host (F10). It is
// only ever consulted for a Secret the gate already classified usable (its leaf is in
// `good`), so a cache miss (or a nil leaf) reports false → the host is treated as not
// covered and falls back to ACME. x509.Certificate.VerifyHostname implements SAN matching
// (including single-label "*.suffix" wildcards).
func (g *TLSSecretGate) Covers(ns, name, host string) bool {
	if g == nil {
		return false
	}
	pem, ok := g.good[ns+"/"+name]
	if !ok || pem.Leaf == nil {
		return false
	}
	return pem.Leaf.VerifyHostname(strings.ToLower(strings.TrimSpace(host))) == nil
}

// Good returns the validated keypair for ns/name (ok=false when the Secret was never
// classified usable this reconcile). Injection uses it to avoid a Secret re-read.
func (g *TLSSecretGate) Good(ns, name string) (CertPEM, bool) {
	if g == nil {
		return CertPEM{}, false
	}
	pem, ok := g.good[ns+"/"+name]
	return pem, ok
}

// Bad returns the map of present-but-corrupt Secrets (ns/name → parse error) so the
// controller can surface warning Events. The returned map is the gate's own; treat it as
// read-only.
func (g *TLSSecretGate) Bad() map[string]string {
	if g == nil {
		return nil
	}
	return g.bad
}
