package cluster

import (
	"strings"
	"testing"

	"github.com/cadi-sh/cadish/internal/cadishfile"
)

// parseBlock lexes+parses a single top-level `cluster { … }` directive out of a
// bare config body and returns it.
func parseBlock(t *testing.T, src string) *cadishfile.Directive {
	t.Helper()
	file, err := cadishfile.Parse("test.cadish", []byte("example.com {\n"+src+"\n}\n"))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	for _, n := range file.Sites[0].Body {
		if d, ok := n.(*cadishfile.Directive); ok && d.Name == "cluster" {
			return d
		}
	}
	t.Fatalf("no cluster directive found")
	return nil
}

func TestParse_Minimal(t *testing.T) {
	d := parseBlock(t, `
cluster {
    self    http://10.0.0.1:6081
    peers   http://10.0.0.1:6081 http://10.0.0.2:6081 http://10.0.0.3:6081
    region  gra
}`)
	cfg, err := Parse(d)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if cfg.Region != "gra" {
		t.Errorf("region = %q, want gra", cfg.Region)
	}
	if cfg.Self != "http://10.0.0.1:6081" {
		t.Errorf("self = %q", cfg.Self)
	}
	if len(cfg.Peers) != 3 {
		t.Fatalf("peers = %d, want 3", len(cfg.Peers))
	}
	// Default mode is read_through (opportunistic, the safest default).
	if cfg.Mode != ModeReadThrough {
		t.Errorf("mode = %v, want read_through", cfg.Mode)
	}
	// Default fallback for owner mode is degraded.
	if cfg.Fallback != FallbackDegraded {
		t.Errorf("fallback = %v, want degraded", cfg.Fallback)
	}
}

// TestParse_PeerStoreDefault pins the default: no `peer_store` line ⇒ PeerStoreLocal
// (the historical tee-into-local-cache behavior). Changing the default is a topology
// decision the operator makes consciously (CAD-52).
func TestParse_PeerStoreDefault(t *testing.T) {
	d := parseBlock(t, `
cluster {
    self    http://10.0.0.1:6081
    peers   http://10.0.0.1:6081 http://10.0.0.2:6081
    region  gra
}`)
	cfg, err := Parse(d)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if cfg.PeerStore != PeerStoreLocal {
		t.Errorf("default peer_store = %v, want local", cfg.PeerStore)
	}
	if cfg.PeerStore.String() != "local" {
		t.Errorf("String() = %q, want local", cfg.PeerStore.String())
	}
}

// TestParse_PeerStore covers both keywords of the `peer_store` knob (CAD-52).
func TestParse_PeerStore(t *testing.T) {
	for _, tc := range []struct {
		kw   string
		want PeerStore
	}{
		{"local", PeerStoreLocal},
		{"none", PeerStoreNone},
	} {
		d := parseBlock(t, `
cluster {
    self       http://10.0.0.1:6081
    peers      http://10.0.0.1:6081 http://10.0.0.2:6081
    region     gra
    peer_store `+tc.kw+`
}`)
		cfg, err := Parse(d)
		if err != nil {
			t.Fatalf("Parse peer_store %s: %v", tc.kw, err)
		}
		if cfg.PeerStore != tc.want {
			t.Errorf("peer_store %s = %v, want %v", tc.kw, cfg.PeerStore, tc.want)
		}
		if cfg.PeerStore.String() != tc.kw {
			t.Errorf("String() = %q, want %q", cfg.PeerStore.String(), tc.kw)
		}
	}
}

// TestParse_PeerStoreErrors covers the rejected forms: an unknown keyword and a
// missing argument each yield a positioned parse error.
func TestParse_PeerStoreErrors(t *testing.T) {
	for _, tc := range []struct {
		name, line, wantSub string
	}{
		{"unknown", "peer_store sometimes", "unknown cluster peer_store"},
		{"missing", "peer_store", "peer_store needs exactly one keyword"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := parseBlock(t, `
cluster {
    self    http://10.0.0.1:6081
    peers   http://10.0.0.1:6081 http://10.0.0.2:6081
    region  gra
    `+tc.line+`
}`)
			_, err := Parse(d)
			if err == nil {
				t.Fatalf("Parse(%q): want error, got nil", tc.line)
			}
			if !strings.Contains(err.Error(), tc.wantSub) {
				t.Errorf("error = %q, want substring %q", err.Error(), tc.wantSub)
			}
		})
	}
}

func TestParse_OwnerModeStrict(t *testing.T) {
	d := parseBlock(t, `
cluster {
    self     http://a:6081
    peers    http://a:6081 http://b:6081
    region   gra
    mode     owner
    fallback strict
}`)
	cfg, err := Parse(d)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if cfg.Mode != ModeOwner {
		t.Errorf("mode = %v, want owner", cfg.Mode)
	}
	if cfg.Fallback != FallbackStrict {
		t.Errorf("fallback = %v, want strict", cfg.Fallback)
	}
}

func TestParse_DynamicPeers(t *testing.T) {
	d := parseBlock(t, `
cluster {
    self    http://10.0.0.1:6081
    peers   dns://cadish-peers:6081
    region  gra
    health  GET /healthz expect 200 interval 1s window 3 threshold 2
}`)
	cfg, err := Parse(d)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if cfg.Health == nil {
		t.Fatalf("health spec not parsed")
	}
	if cfg.Health.ExpectCode != 200 {
		t.Errorf("expect = %d", cfg.Health.ExpectCode)
	}
}

func TestParse_Errors(t *testing.T) {
	cases := map[string]string{
		"no peers": `cluster {
    self   http://a:6081
    region gra
}`,
		"no self": `cluster {
    peers  http://a:6081
    region gra
}`,
		"no region": `cluster {
    self  http://a:6081
    peers http://a:6081
}`,
		"self not in peers": `cluster {
    self   http://z:6081
    peers  http://a:6081 http://b:6081
    region gra
}`,
		"bad mode": `cluster {
    self   http://a:6081
    peers  http://a:6081
    region gra
    mode   bogus
}`,
		"named cluster rejected": `cluster pool {
    self   http://a:6081
    peers  http://a:6081
    region gra
}`,
	}
	for name, src := range cases {
		t.Run(name, func(t *testing.T) {
			d := parseBlock(t, src)
			if _, err := Parse(d); err == nil {
				t.Fatalf("expected error for %q", name)
			}
		})
	}
}

// A dynamic (dns:// / k8s://) `self` cannot be self-identified in owner mode (the
// ring resolves to concrete IPs while `self` stays the unresolved host), so it is
// rejected at parse time; a static http(s):// self is accepted.
func TestParse_SelfMustBeStatic(t *testing.T) {
	bad := map[string]string{
		"dns self": `cluster {
    self    dns://cadish-peers:6081
    peers   dns://cadish-peers:6081
    region  gra
}`,
		"k8s self": `cluster {
    self    k8s://cadish.default:6081
    peers   k8s://cadish.default:6081
    region  gra
}`,
	}
	for name, src := range bad {
		t.Run(name, func(t *testing.T) {
			d := parseBlock(t, src)
			_, err := Parse(d)
			if err == nil {
				t.Fatalf("expected error for a non-static self (%s)", name)
			}
			if !strings.Contains(err.Error(), "static http(s):// URL") {
				t.Errorf("error should explain static-self requirement, got: %v", err)
			}
		})
	}
	t.Run("static self ok", func(t *testing.T) {
		d := parseBlock(t, `cluster {
    self    http://10.0.0.1:6081
    peers   http://10.0.0.1:6081 dns://cadish-peers:6081
    region  gra
}`)
		if _, err := Parse(d); err != nil {
			t.Fatalf("static self with a dynamic peer should parse: %v", err)
		}
	})
}

// A `cluster NAME { to … }` LB-pool block (the pre-existing upstream-pool form)
// must NOT be parsed as a membership block — IsMembershipBlock distinguishes them
// by shape (no name + a `peers` directive).
func TestIsMembershipBlock(t *testing.T) {
	pool := parseBlock(t, `cluster peers { to http://a:6081; shard_by url }`)
	if IsMembershipBlock(pool) {
		t.Errorf("named LB-pool cluster wrongly classified as membership")
	}
	mem := parseBlock(t, `cluster { self http://a:6081; peers http://a:6081; region gra }`)
	if !IsMembershipBlock(mem) {
		t.Errorf("membership cluster not recognized")
	}
}

func TestParse_PositionedError(t *testing.T) {
	d := parseBlock(t, `cluster {
    self   http://a:6081
    peers  http://a:6081
    region gra
    mode   bogus
}`)
	_, err := Parse(d)
	if err == nil {
		t.Fatal("want error")
	}
	if !strings.Contains(err.Error(), "test.cadish:") {
		t.Errorf("error not positioned: %v", err)
	}
}
