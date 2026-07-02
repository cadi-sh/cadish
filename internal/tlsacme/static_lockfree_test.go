package tlsacme

import (
	"bytes"
	"crypto/tls"
	"sync"
	"testing"
)

// certLeaf returns the leaf DER of the cert a handshake for host resolves to, so tests
// can assert WHICH keypair was served (not just that one was).
func certLeaf(t *testing.T, m *Manager, host string) []byte {
	t.Helper()
	c, err := m.getCertificate(&tls.ClientHelloInfo{ServerName: host})
	if err != nil {
		t.Fatalf("getCertificate(%q): %v", host, err)
	}
	if len(c.Certificate) == 0 {
		t.Fatalf("getCertificate(%q): empty chain", host)
	}
	return c.Certificate[0]
}

// TestStaticReloadSwapsCertSet proves the lock-free static branch still swaps its
// keypair set correctly on reload: a handshake resolves the OLD cert before reload and
// the NEW cert after, and a host dropped from the config stops being served. This is
// the reload-is-the-spec pin for folding the static set into the atomic hostState.
func TestStaticReloadSwapsCertSet(t *testing.T) {
	aCert, aKey := genSelfSigned(t, "a.example.com")
	bCert, bKey := genSelfSigned(t, "b.example.com")

	m, err := NewManager([]SiteConfig{
		{Hosts: []string{"a.example.com"}, TLS: SiteTLS{Mode: ModeStatic, CertFile: aCert, KeyFile: aKey}},
	}, Options{CacheDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}

	leafA := certLeaf(t, m, "a.example.com")

	// Reload to a DIFFERENT static site (b.example.com), dropping a.example.com.
	if err := m.Reload([]SiteConfig{
		{Hosts: []string{"b.example.com"}, TLS: SiteTLS{Mode: ModeStatic, CertFile: bCert, KeyFile: bKey}},
	}); err != nil {
		t.Fatalf("reload: %v", err)
	}

	leafB := certLeaf(t, m, "b.example.com")
	if bytes.Equal(leafA, leafB) {
		t.Fatal("reload did not swap the static keypair (a and b served the same leaf)")
	}
	// a.example.com was dropped from the static set → a non-matching SNI is now refused
	// (no ACME source configured, so no other branch can serve it).
	if _, err := m.getCertificate(&tls.ClientHelloInfo{ServerName: "a.example.com"}); err == nil {
		t.Fatal("a.example.com must stop being served after it is reloaded out")
	}

	// Case-insensitive SNI still resolves (normalize-once path).
	leafBUpper := certLeaf(t, m, "B.EXAMPLE.COM")
	if !bytes.Equal(leafB, leafBUpper) {
		t.Fatal("mixed-case SNI did not resolve to the same static cert")
	}
}

// TestStaticHandshakeConcurrentWithReload hammers the lock-free getCertificate path
// with concurrent handshakes while reloads swap the hostState underneath. Under -race
// this proves dropping the staticSource RWMutex is safe: the source is immutable after
// publish and each handshake loads a consistent atomic snapshot. Every handshake must
// resolve to one of the two valid leaves, never a torn/nil cert.
func TestStaticHandshakeConcurrentWithReload(t *testing.T) {
	aCert, aKey := genSelfSigned(t, "host.example.com")
	bCert, bKey := genSelfSigned(t, "host.example.com")

	siteA := []SiteConfig{{Hosts: []string{"host.example.com"}, TLS: SiteTLS{Mode: ModeStatic, CertFile: aCert, KeyFile: aKey}}}
	siteB := []SiteConfig{{Hosts: []string{"host.example.com"}, TLS: SiteTLS{Mode: ModeStatic, CertFile: bCert, KeyFile: bKey}}}

	m, err := NewManager(siteA, Options{CacheDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	leafA := certLeaf(t, m, "host.example.com")
	m.Reload(siteB)
	leafB := certLeaf(t, m, "host.example.com")
	m.Reload(siteA)

	stop := make(chan struct{})
	var readers, writers sync.WaitGroup

	// Handshakers run until the reloaders finish and close stop.
	for r := 0; r < 8; r++ {
		readers.Add(1)
		go func() {
			defer readers.Done()
			for {
				select {
				case <-stop:
					return
				default:
					c, err := m.getCertificate(&tls.ClientHelloInfo{ServerName: "host.example.com"})
					if err != nil || len(c.Certificate) == 0 {
						t.Errorf("handshake failed mid-reload: err=%v", err)
						return
					}
					leaf := c.Certificate[0]
					if !bytes.Equal(leaf, leafA) && !bytes.Equal(leaf, leafB) {
						t.Errorf("handshake served an unknown/torn cert")
						return
					}
				}
			}
		}()
	}

	// Reloaders swap between the two valid states, then signal the handshakers to stop.
	for w := 0; w < 2; w++ {
		writers.Add(1)
		go func() {
			defer writers.Done()
			for i := 0; i < 2000; i++ {
				if i%2 == 0 {
					m.Reload(siteB)
				} else {
					m.Reload(siteA)
				}
			}
		}()
	}

	writers.Wait()
	close(stop)
	readers.Wait()
}
