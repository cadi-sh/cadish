package check

import "testing"

// TestCheck_ClusterPeerWithoutTrustProxy_Warns: a cluster membership block whose peer/self
// IPs are not covered by any trust_proxy CIDR breaks the X-Cadish-Peer loop guard, so check
// must warn (cluster-peer-untrusted).
func TestCheck_ClusterPeerWithoutTrustProxy_Warns(t *testing.T) {
	src := []byte(`example.com {
	tls off
	cache { ram 64MiB }
	upstream backend { to http://origin.example.com }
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
	if codes(r)["cluster-peer-untrusted"] == 0 {
		t.Fatalf("expected a cluster-peer-untrusted warning; codes=%v", codes(r))
	}
}

// TestCheck_ClusterPeerWithTrustProxy_Clean: with a trust_proxy CIDR covering the peer IPs
// the loop guard holds, so no warning.
func TestCheck_ClusterPeerWithTrustProxy_Clean(t *testing.T) {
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
	if codes(r)["cluster-peer-untrusted"] != 0 {
		t.Fatalf("trust_proxy covers the peers — expected no warning; codes=%v", codes(r))
	}
}

// TestCheck_ClusterPeerTrustProxyViaGeoBlock_Clean: the geo { trust_proxy … } source also
// satisfies coverage (the runtime unions both).
func TestCheck_ClusterPeerTrustProxyViaGeoBlock_Clean(t *testing.T) {
	src := []byte(`example.com {
	tls off
	cache { ram 64MiB }
	upstream backend { to http://origin.example.com }
	geo { trust_proxy 10.0.0.0/8 }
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
	if codes(r)["cluster-peer-untrusted"] != 0 {
		t.Fatalf("geo trust_proxy covers the peers — expected no warning; codes=%v", codes(r))
	}
}

// TestCheck_ClusterPeerTrustProxyInAnotherSite_Clean proves the union is CROSS-SITE: the
// cluster block sits in one site while the covering trust_proxy is declared in another.
// The peer listener is process-global, so any site's trust set counts.
func TestCheck_ClusterPeerTrustProxyInAnotherSite_Clean(t *testing.T) {
	src := []byte(`a.example.com {
	tls off
	cache { ram 64MiB }
	upstream backend { to http://origin.example.com }
	cluster {
		self   http://10.0.0.1:80
		peers  http://10.0.0.1:80 http://10.0.0.2:80
		region gra
	}
	cache_ttl default ttl 60s
}
b.example.com {
	tls off
	cache { ram 64MiB }
	upstream backend { to http://origin.example.com }
	trust_proxy 10.0.0.0/8
	cache_ttl default ttl 60s
}
`)
	r, err := CheckSource("test.cadish", src)
	if err != nil {
		t.Fatalf("CheckSource: %v", err)
	}
	if codes(r)["cluster-peer-untrusted"] != 0 {
		t.Fatalf("another site's trust_proxy covers the peers — expected no warning; codes=%v", codes(r))
	}
}

// TestCheck_ClusterPeerHostnames_Skipped: peers given as DNS names (not literal IPs) are
// resolved only at runtime, so the linter must not warn — it cannot know their addresses.
func TestCheck_ClusterPeerHostnames_Skipped(t *testing.T) {
	src := []byte(`example.com {
	tls off
	cache { ram 64MiB }
	upstream backend { to http://origin.example.com }
	cluster {
		self   http://node-a.internal:80
		peers  http://node-a.internal:80 http://node-b.internal:80
		region gra
	}
	cache_ttl default ttl 60s
}
`)
	r, err := CheckSource("test.cadish", src)
	if err != nil {
		t.Fatalf("CheckSource: %v", err)
	}
	if codes(r)["cluster-peer-untrusted"] != 0 {
		t.Fatalf("hostname peers should be skipped (runtime resolution) — expected no warning; codes=%v", codes(r))
	}
}

// TestCheck_ClusterPeerPartialCoverage_Warns: one peer IP is covered by trust_proxy but the
// other is not — the uncovered one still breaks the guard, so warn.
func TestCheck_ClusterPeerPartialCoverage_Warns(t *testing.T) {
	src := []byte(`example.com {
	tls off
	cache { ram 64MiB }
	upstream backend { to http://origin.example.com }
	trust_proxy 10.0.0.0/24
	cluster {
		self   http://10.0.0.1:80
		peers  http://10.0.0.1:80 http://10.9.9.9:80
		region gra
	}
	cache_ttl default ttl 60s
}
`)
	r, err := CheckSource("test.cadish", src)
	if err != nil {
		t.Fatalf("CheckSource: %v", err)
	}
	if codes(r)["cluster-peer-untrusted"] == 0 {
		t.Fatalf("an uncovered peer (10.9.9.9) should warn; codes=%v", codes(r))
	}
}
