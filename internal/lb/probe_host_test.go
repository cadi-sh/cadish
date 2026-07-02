package lb

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cadi-sh/cadish/internal/origin/httporigin"
)

// TestProbeHostChain pins the CAD-44 probe-Host defaulting chain (Config.probeHost):
// explicit `host` → fixed `host_header` → `sni` (HTTPS only) → "" (the `to` host).
func TestProbeHostChain(t *testing.T) {
	fixed := HostHeaderPolicy{Policy: httporigin.HostFixed, Value: "fixed.example.com"}
	tests := []struct {
		name  string
		cfg   Config
		https bool
		want  string
	}{
		{"explicit-host-wins", Config{Health: &HealthSpec{Host: "h.example.com"}, HostHeader: fixed, SNI: "sni.example.com"}, true, "h.example.com"},
		{"host-header-fixed-beats-sni", Config{Health: &HealthSpec{}, HostHeader: fixed, SNI: "sni.example.com"}, true, "fixed.example.com"},
		{"sni-for-https", Config{Health: &HealthSpec{}, SNI: "sni.example.com"}, true, "sni.example.com"},
		{"sni-skipped-for-http", Config{Health: &HealthSpec{}, SNI: "sni.example.com"}, false, ""},
		{"host-header-preserve-ignored", Config{Health: &HealthSpec{}, HostHeader: HostHeaderPolicy{Policy: httporigin.HostPreserve}}, true, ""},
		{"host-header-origin-ignored", Config{Health: &HealthSpec{}, HostHeader: HostHeaderPolicy{Policy: httporigin.HostOrigin}}, true, ""},
		{"nothing-set", Config{Health: &HealthSpec{}}, true, ""},
		{"no-health-spec", Config{}, true, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.cfg.probeHost(tt.https); got != tt.want {
				t.Errorf("probeHost(%v) = %q, want %q", tt.https, got, tt.want)
			}
		})
	}
}

// TestProbeSendsHostHeader verifies probe() actually puts the resolved host on the
// wire: an httptest server captures r.Host for the explicit-host and default (empty)
// cases.
func TestProbeSendsHostHeader(t *testing.T) {
	var mu sync.Mutex
	var gotHost string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		gotHost = r.Host
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	spec := &HealthSpec{Method: "GET", Path: "/", ExpectCode: 200, Window: 1, Threshold: 1}
	srvHost := strings.TrimPrefix(srv.URL, "http://") // 127.0.0.1:port

	cases := []struct {
		name string
		host string
		want string
	}{
		{"explicit-host", "vhost.example.com", "vhost.example.com"},
		{"empty-defaults-to-to-host", "", srvHost},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var fmu sync.Mutex
			fsm := newHealthFSM(1, 1, false)
			probe(context.Background(), srv.Client(), srv.URL, c.host, spec, &fmu, fsm)
			mu.Lock()
			got := gotHost
			mu.Unlock()
			if got != c.want {
				t.Errorf("r.Host = %q, want %q", got, c.want)
			}
			if !fsm.healthy() {
				t.Error("expected backend healthy after a 200 probe")
			}
		})
	}
}

// TestProbeAllAppliesHostHeaderRung is the end-to-end wiring check for a plaintext
// backend: New→probeAll must derive the Host from a fixed `host_header` (no `host`
// token, HTTP so no sni) and send it, flipping the backend UP. The `to` is an IP
// literal, exactly the CAD-44 scenario that would otherwise probe with Host: <ip>.
func TestProbeAllAppliesHostHeaderRung(t *testing.T) {
	var mu sync.Mutex
	var gotHost string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		gotHost = r.Host
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	cfg := staticCfg(t, RoundRobin, srv.URL) // http://127.0.0.1:port — an IP literal
	cfg.Health = &HealthSpec{Method: "GET", Path: "/", ExpectCode: 200, Interval: time.Hour, Window: 1, Threshold: 1}
	cfg.HostHeader = HostHeaderPolicy{Policy: httporigin.HostFixed, Value: "app.example.com"}
	u, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	u.probeAll(context.Background())
	mu.Lock()
	got := gotHost
	mu.Unlock()
	if got != "app.example.com" {
		t.Errorf("probe Host = %q, want app.example.com", got)
	}
	for _, b := range mustBackends(u) {
		if !b.eligible(time.Now()) {
			t.Errorf("backend %s still DOWN after a good host-aware probe", b.baseURL)
		}
	}
}

// TestProbeHTTPSHonorsSNIAndHost drives an HTTPS probe end-to-end (New→probeAll)
// against a TLS httptest server that records BOTH the Host header and the TLS
// ClientHello ServerName. It pins the two HTTPS rungs of CAD-44:
//   - with no `host` token, `sni` supplies the Host header AND the ServerName;
//   - an explicit `host` overrides the Host header while `sni` still drives the TLS
//     handshake ServerName.
func TestProbeHTTPSHonorsSNIAndHost(t *testing.T) {
	var mu sync.Mutex
	var gotHost, gotSNI string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		gotHost = r.Host
		if r.TLS != nil {
			gotSNI = r.TLS.ServerName
		}
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	tests := []struct {
		name     string
		hostTok  string
		wantHost string
	}{
		{"sni-supplies-host", "", "www.example.com"},
		{"host-overrides-host-header", "override.example.com", "override.example.com"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mu.Lock()
			gotHost, gotSNI = "", ""
			mu.Unlock()

			cfg := staticCfg(t, RoundRobin, srv.URL) // https://127.0.0.1:port
			cfg.Health = &HealthSpec{Method: "GET", Path: "/", ExpectCode: 200, Interval: time.Hour, Window: 1, Threshold: 1, Host: tt.hostTok}
			cfg.SNI = "www.example.com"
			cfg.Insecure = true // the httptest cert does not match www.example.com
			u, err := New(cfg)
			if err != nil {
				t.Fatal(err)
			}
			u.probeAll(context.Background())

			mu.Lock()
			host, sni := gotHost, gotSNI
			mu.Unlock()
			if host != tt.wantHost {
				t.Errorf("Host header = %q, want %q", host, tt.wantHost)
			}
			if sni != "www.example.com" {
				t.Errorf("TLS ServerName = %q, want www.example.com (sni must drive the handshake regardless of the host token)", sni)
			}
			for _, b := range mustBackends(u) {
				if !b.eligible(time.Now()) {
					t.Errorf("backend %s still DOWN after a good HTTPS probe", b.baseURL)
				}
			}
		})
	}
}
