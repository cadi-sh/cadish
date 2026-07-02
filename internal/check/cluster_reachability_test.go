package check

import (
	"strings"
	"testing"
)

// hasBuildErrorContaining reports whether the report carries a build-error diagnostic
// whose message contains substr.
func hasBuildErrorContaining(r *Report, substr string) bool {
	for _, d := range r.Diagnostics {
		if d.Code == "build-error" && strings.Contains(d.Message, substr) {
			return true
		}
	}
	return false
}

// TestCheck_ClusterPeerListener_StandaloneTLSTrap is CAD-43: a TLS-terminating site with
// a `cluster { self http://IP:6081 }` but NO `listen` is the standalone-TLS trap — peers
// can never reach this node (:80 redirects, :443 fails cert-vs-IP), so `cadish check`
// must ERROR, mirroring `cadish run`'s startup validation.
func TestCheck_ClusterPeerListener_StandaloneTLSTrap(t *testing.T) {
	src := []byte(`example.com {
	tls { acme ops@example.com }
	cache { ram 64MiB }
	upstream backend { to http://origin.example.com }
	trust_proxy 10.0.0.0/8
	cluster {
		self   http://10.0.0.1:6081
		peers  http://10.0.0.1:6081 http://10.0.0.2:6081
		region gra
	}
	cache_ttl default ttl 60s
}
`)
	r, err := CheckSource("test.cadish", src)
	if err != nil {
		t.Fatalf("CheckSource: %v", err)
	}
	if !hasBuildErrorContaining(r, "terminates TLS") {
		t.Fatalf("expected a build-error about the standalone-TLS peer-listener trap; diagnostics=%v", r.Diagnostics)
	}
}

// TestCheck_ClusterPeerListener_WithListenClean proves the fix lints clean: adding the
// dedicated `cluster { listen … }` makes the self port reachable.
func TestCheck_ClusterPeerListener_WithListenClean(t *testing.T) {
	src := []byte(`example.com {
	tls { acme ops@example.com }
	cache { ram 64MiB }
	upstream backend { to http://origin.example.com }
	trust_proxy 10.0.0.0/8
	cluster {
		self   http://10.0.0.1:6081
		peers  http://10.0.0.1:6081 http://10.0.0.2:6081
		listen 10.0.0.1:6081
		region gra
	}
	cache_ttl default ttl 60s
}
`)
	r, err := CheckSource("test.cadish", src)
	if err != nil {
		t.Fatalf("CheckSource: %v", err)
	}
	if hasBuildErrorContaining(r, "TLS") || hasBuildErrorContaining(r, "listener") {
		t.Fatalf("valid standalone-TLS cluster config should lint clean; diagnostics=%v", r.Diagnostics)
	}
}

// TestCheck_ClusterPeerListener_PlainK8sClean proves the k8s topology (no local TLS, self
// on the plain data port) needs no `listen` and lints clean.
func TestCheck_ClusterPeerListener_PlainK8sClean(t *testing.T) {
	src := []byte(`example.com {
	tls off
	cache { ram 64MiB }
	upstream backend { to http://origin.example.com }
	trust_proxy 10.0.0.0/8
	cluster {
		self   http://10.0.0.1:80
		peers  http://10.0.0.1:80 http://10.0.0.2:80
		region gra
	}
	cache_ttl default ttl 60s
}
`)
	r, err := CheckSource("test.cadish", src)
	if err != nil {
		t.Fatalf("CheckSource: %v", err)
	}
	if hasBuildErrorContaining(r, "listener") || hasBuildErrorContaining(r, "TLS") {
		t.Fatalf("plain k8s-topology cluster config should lint clean; diagnostics=%v", r.Diagnostics)
	}
}
