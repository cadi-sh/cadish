package server

import (
	"net/http"
	"testing"
)

const clusterListenMsg = "`cluster listen` address change is ignored until restart"

// clusterBody renders a plain (no-TLS) single-site config with a cluster membership whose
// self/listen use peerPort; the peer set spans two ports so `self` ∈ peers. The single %s
// is the origin URL (newServerForWarn/applyString fill it).
func clusterBody(peerPort string) string {
	return `a.test {
	cache { ram 64MiB }
	upstream u { to %s }
	trust_proxy 127.0.0.0/8
	cluster {
		self   http://127.0.0.1:` + peerPort + `
		peers  http://127.0.0.1:` + peerPort + ` http://127.0.0.1:9099
		listen 127.0.0.1:` + peerPort + `
		region gra
	}
	cache_ttl default ttl 300s
}
`
}

// TestReloadWarnsOnClusterListenChange proves a reload that changes `cluster listen` WARNs:
// peer listeners are bound once at startup (like :443), so the change is NOT applied live
// and the operator must be told a restart is required (CAD-43).
func TestReloadWarnsOnClusterListenChange(t *testing.T) {
	origin := newCountingOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	})
	// peers must resolve to 127.0.0.1:9099 in the second config too, so self ∈ peers; use a
	// distinct peer port for `self`/`listen` between the two configs.
	srv, cap := newServerForWarn(t, clusterBody("6081"), origin.srv.URL)
	applyString(t, srv, clusterBody("7091"), origin.srv.URL)

	warns := cap.warnsContaining(clusterListenMsg)
	if len(warns) != 1 {
		t.Fatalf("got %d cluster-listen-change warnings, want 1: %+v", len(warns), warns)
	}
	if got := warns[0].attrs["running"]; got != "127.0.0.1:6081" {
		t.Errorf("warning running=%q, want 127.0.0.1:6081", got)
	}
	if got := warns[0].attrs["new"]; got != "127.0.0.1:7091" {
		t.Errorf("warning new=%q, want 127.0.0.1:7091", got)
	}
}

// TestReloadNoWarnWhenClusterListenUnchanged proves the warning is gated on an ACTUAL
// change: a reload that keeps the same `cluster listen` address is silent.
func TestReloadNoWarnWhenClusterListenUnchanged(t *testing.T) {
	origin := newCountingOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	})
	srv, cap := newServerForWarn(t, clusterBody("6081"), origin.srv.URL)
	applyString(t, srv, clusterBody("6081"), origin.srv.URL)

	if warns := cap.warnsContaining(clusterListenMsg); len(warns) != 0 {
		t.Fatalf("unchanged cluster listen must not warn, got %d: %+v", len(warns), warns)
	}
}
